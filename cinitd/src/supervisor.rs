//! Supervisor de servicios: arranque en paralelo por dependencias, listo por
//! socket, reinicio con espera creciente y recolección de huérfanos.
//!
//! Sin hilos ni `sleep` en el camino de PID 1: se duerme en `poll()` sobre un
//! `signalfd` de SIGCHLD, con el tiempo hasta el próximo evento como límite.

use crate::units::{Restart, Unit};
use std::collections::VecDeque;
use std::os::fd::RawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const RESTART_WINDOW: Duration = Duration::from_secs(60);
const MAX_RESTARTS_IN_WINDOW: usize = 5;
const MAX_BACKOFF_MS: u64 = 30_000;
const READY_POLL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Waiting,
    Starting { pid: i32 },
    Running { pid: i32 },
    /// Se le envió SIGKILL por no estar lista a tiempo; falta recoger su salida.
    Killing { pid: i32 },
    Backoff { until: Instant },
    Done,
    Failed(String),
}

impl State {
    fn pid(&self) -> Option<i32> {
        match self {
            State::Starting { pid } | State::Running { pid } | State::Killing { pid } => Some(*pid),
            _ => None,
        }
    }
    pub fn label(&self) -> String {
        match self {
            State::Waiting => "esperando".into(),
            State::Starting { .. } => "arrancando".into(),
            State::Running { .. } => "en marcha".into(),
            State::Killing { .. } => "terminándose".into(),
            State::Backoff { .. } => "reinicio pendiente".into(),
            State::Done => "hecha".into(),
            State::Failed(r) => format!("fallida: {r}"),
        }
    }
}

struct Slot {
    unit: Unit,
    state: State,
    started_at: Option<Instant>,
    restarts: VecDeque<Instant>,
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Carpeta de logs por unidad (`<name>.log`). Se crea si falta.
    pub log_dir: PathBuf,
    /// PID 1: recoge cualquier hijo (huérfanos incluidos). En pruebas, solo los propios.
    pub reap_all: bool,
    pub path_env: String,
}

impl Default for Config {
    fn default() -> Self {
        Config { log_dir: PathBuf::from("/run/cosmic/log"), reap_all: true, path_env: "/usr/bin".into() }
    }
}

pub struct Supervisor {
    slots: Vec<Slot>,
    cfg: Config,
    sigfd: Option<RawFd>,
    boot: Instant,
}

fn log(msg: &str) {
    eprintln!("[CinitD] {msg}");
}

impl Supervisor {
    /// `units` ya validadas y en orden topológico (`units::load_dir`).
    pub fn new(units: Vec<Unit>, cfg: Config) -> Supervisor {
        let slots = units
            .into_iter()
            .map(|unit| Slot { unit, state: State::Waiting, started_at: None, restarts: VecDeque::new() })
            .collect();
        Supervisor { slots, cfg, sigfd: None, boot: Instant::now() }
    }

    /// Bloquea SIGCHLD y lo recibe por un descriptor. Solo para PID 1.
    pub fn enable_signalfd(&mut self) -> std::io::Result<()> {
        // SAFETY: llamadas libc con estructuras locales inicializadas.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, libc::SIGCHLD);
            if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            self.sigfd = Some(fd);
        }
        Ok(())
    }

    pub fn status(&self) -> Vec<(String, String)> {
        self.slots.iter().map(|s| (s.unit.name.clone(), s.state.label())).collect()
    }

    pub fn state_of(&self, name: &str) -> Option<&State> {
        self.slots.iter().find(|s| s.unit.name == name).map(|s| &s.state)
    }

    /// Nada más que hacer nunca: todo está hecho, fallido o sin unidades.
    pub fn all_settled(&self) -> bool {
        self.slots.iter().all(|s| matches!(s.state, State::Done | State::Failed(_) | State::Running { .. }))
    }

    fn dep_status(&self, name: &str) -> Result<bool, String> {
        match self.slots.iter().find(|s| s.unit.name == name).map(|s| &s.state) {
            Some(State::Running { .. }) | Some(State::Done) => Ok(true),
            Some(State::Failed(_)) => Err(format!("la dependencia {name} falló")),
            _ => Ok(false),
        }
    }

    /// Avanza todo lo que se pueda. Devuelve cuánto esperar hasta el próximo evento propio.
    pub fn tick(&mut self, now: Instant) -> Option<Duration> {
        loop {
            let mut changed = false;
            for i in 0..self.slots.len() {
                match self.slots[i].state.clone() {
                    State::Waiting => {
                        let mut all = true;
                        let mut failed: Option<String> = None;
                        for d in self.slots[i].unit.after.clone() {
                            match self.dep_status(&d) {
                                Ok(true) => {}
                                Ok(false) => all = false,
                                Err(e) => failed = Some(e),
                            }
                        }
                        if let Some(e) = failed {
                            log(&format!("{}: {e}", self.slots[i].unit.name));
                            self.slots[i].state = State::Failed(e);
                            changed = true;
                        } else if all {
                            self.spawn(i, now);
                            changed = true;
                        }
                    }
                    State::Starting { pid } => {
                        // Unidad de un solo disparo (sin socket): lista cuando sale bien; sin plazo.
                        if self.slots[i].unit.ready_socket.is_none() {
                            continue;
                        }
                        let (sock, timeout) = {
                            let u = &self.slots[i].unit;
                            (u.ready_socket.clone(), Duration::from_millis(u.ready_timeout_ms))
                        };
                        let since = self.slots[i].started_at.unwrap_or(now);
                        if sock.as_deref().is_some_and(is_socket) {
                            log(&format!("{} lista (+{} ms)", self.slots[i].unit.name, (now - self.boot).as_millis()));
                            self.slots[i].state = State::Running { pid };
                            changed = true;
                        } else if now.duration_since(since) >= timeout {
                            log(&format!("{}: no estuvo lista en {} ms; se termina", self.slots[i].unit.name, timeout.as_millis()));
                            // SAFETY: kill sobre un hijo propio.
                            unsafe { libc::kill(pid, libc::SIGKILL) };
                            self.slots[i].state = State::Killing { pid };
                            changed = true;
                        }
                    }
                    State::Backoff { until } if now >= until => {
                        self.spawn(i, now);
                        changed = true;
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
        let mut wake: Option<Duration> = None;
        let mut min = |d: Duration| wake = Some(wake.map_or(d, |w| w.min(d)));
        for s in &self.slots {
            match &s.state {
                State::Starting { .. } if s.unit.ready_socket.is_some() => {
                    let since = s.started_at.unwrap_or(now);
                    let left = Duration::from_millis(s.unit.ready_timeout_ms).saturating_sub(now.duration_since(since));
                    min(READY_POLL.min(left.max(Duration::from_millis(1))));
                }
                State::Backoff { until } => min(until.saturating_duration_since(now).max(Duration::from_millis(1))),
                _ => {}
            }
        }
        wake
    }

    fn spawn(&mut self, i: usize, now: Instant) {
        let u = self.slots[i].unit.clone();
        let _ = std::fs::create_dir_all(&self.cfg.log_dir);
        let logfile = std::fs::OpenOptions::new().create(true).append(true).open(self.cfg.log_dir.join(format!("{}.log", u.name)));
        let (out, err) = match logfile.and_then(|f| f.try_clone().map(|g| (f, g))) {
            Ok((a, b)) => (Stdio::from(a), Stdio::from(b)),
            Err(_) => (Stdio::null(), Stdio::null()),
        };
        let mut cmd = Command::new(&u.exec[0]);
        cmd.args(&u.exec[1..]).env_clear().env("PATH", &self.cfg.path_env);
        for (k, v) in &u.env {
            cmd.env(k, v);
        }
        cmd.stdin(Stdio::null()).stdout(out).stderr(err);
        // SAFETY: solo funciones seguras para señales asíncronas (sigprocmask, setsid).
        unsafe {
            cmd.pre_exec(|| {
                // los hijos no deben heredar SIGCHLD bloqueada
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        match cmd.spawn() {
            Ok(c) => {
                let pid = c.id() as i32;
                self.slots[i].started_at = Some(now);
                if let Some(sock) = &u.ready_socket {
                    log(&format!("{} lanzada (pid {pid}), esperando {}", u.name, sock.display()));
                    self.slots[i].state = State::Starting { pid };
                } else if u.restart == Restart::No {
                    log(&format!("{} lanzada (pid {pid}); los que dependen de ella esperan a que termine", u.name));
                    self.slots[i].state = State::Starting { pid };
                } else {
                    log(&format!("{} lanzada (pid {pid}) +{} ms", u.name, (now - self.boot).as_millis()));
                    self.slots[i].state = State::Running { pid };
                }
            }
            Err(e) => {
                log(&format!("{}: no se pudo lanzar {}: {e}", u.name, u.exec[0]));
                self.slots[i].state = State::Failed(format!("no se pudo lanzar: {e}"));
            }
        }
    }

    fn handle_exit(&mut self, pid: i32, raw: i32, now: Instant) {
        let Some(i) = self.slots.iter().position(|s| s.state.pid() == Some(pid)) else {
            log(&format!("hijo huérfano recogido (pid {pid})"));
            return;
        };
        let killed_for_timeout = matches!(self.slots[i].state, State::Killing { .. });
        let ok = libc::WIFEXITED(raw) && libc::WEXITSTATUS(raw) == 0 && !killed_for_timeout;
        let how = if libc::WIFEXITED(raw) {
            format!("salió con código {}", libc::WEXITSTATUS(raw))
        } else {
            format!("murió por la señal {}", libc::WTERMSIG(raw))
        };
        let name = self.slots[i].unit.name.clone();
        log(&format!("{name}: {how}"));
        let restart = match self.slots[i].unit.restart {
            Restart::Always => true,
            Restart::OnFailure => !ok,
            Restart::No => false,
        };
        if !restart {
            self.slots[i].state = if ok { State::Done } else { State::Failed(how) };
            return;
        }
        let s = &mut self.slots[i];
        s.restarts.push_back(now);
        while s.restarts.front().is_some_and(|t| now.duration_since(*t) > RESTART_WINDOW) {
            s.restarts.pop_front();
        }
        if s.restarts.len() > MAX_RESTARTS_IN_WINDOW {
            log(&format!("{name}: demasiados reinicios seguidos; se abandona"));
            s.state = State::Failed("demasiados reinicios".into());
            return;
        }
        let shift = (s.restarts.len() as u32 - 1).min(16);
        let delay = s.unit.restart_delay_ms.saturating_mul(1u64 << shift).min(MAX_BACKOFF_MS);
        s.state = State::Backoff { until: now + Duration::from_millis(delay) };
    }

    /// Recoge hijos terminados sin bloquear.
    pub fn poll_exits(&mut self, now: Instant) {
        if self.cfg.reap_all {
            loop {
                let mut raw = 0i32;
                // SAFETY: waitpid con un puntero a una variable local.
                let pid = unsafe { libc::waitpid(-1, &mut raw, libc::WNOHANG) };
                if pid <= 0 {
                    return; // 0: nadie más terminó; -1: no hay hijos
                }
                self.handle_exit(pid, raw, now);
            }
        }
        // Solo los hijos propios (pruebas).
        let pids: Vec<i32> = self.slots.iter().filter_map(|s| s.state.pid()).collect();
        for p in pids {
            let mut raw = 0i32;
            // SAFETY: igual, sobre un hijo propio.
            if unsafe { libc::waitpid(p, &mut raw, libc::WNOHANG) } == p {
                self.handle_exit(p, raw, now);
            }
        }
    }

    /// Una vuelta: avanza, duerme hasta el próximo evento, recoge salidas.
    pub fn step(&mut self, max_wait: Option<Duration>) {
        let wake = self.tick(Instant::now());
        let wait = match (wake, max_wait) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        match self.sigfd {
            Some(fd) => {
                let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                let ms = wait.map_or(-1, |d| d.as_millis().min(i32::MAX as u128) as i32);
                // SAFETY: un solo pollfd válido.
                unsafe { libc::poll(&mut p, 1, ms) };
                let mut buf = [0u8; std::mem::size_of::<libc::signalfd_siginfo>()];
                // SAFETY: lectura no bloqueante hasta vaciar el descriptor.
                while unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) } > 0 {}
            }
            None => std::thread::sleep(wait.unwrap_or(Duration::from_millis(10)).min(Duration::from_millis(10))),
        }
        self.poll_exits(Instant::now());
    }

    /// Bucle de PID 1: no termina nunca.
    pub fn run_forever(&mut self) -> ! {
        log(&format!("supervisor activo con {} unidades", self.slots.len()));
        loop {
            self.step(None);
        }
    }
}

fn is_socket(p: &std::path::Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
}
