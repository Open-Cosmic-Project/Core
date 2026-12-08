use cinitd::supervisor::{Config, State, Supervisor};
use cinitd::units::{load_dir, Loaded};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, Instant};

fn put(dir: &Path, file: &str, text: &str) {
    let p = dir.join(file);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn sup(d: &Path, logs: &Path) -> (Supervisor, Loaded) {
    let l = load_dir(d, None);
    assert!(l.problems.is_empty(), "{:?}", l.problems);
    let cfg = Config { log_dir: logs.to_path_buf(), reap_all: false, path_env: "/usr/bin:/bin".into() };
    (Supervisor::new(l.units.clone(), cfg), l)
}

fn run_until(s: &mut Supervisor, secs: u64, mut f: impl FnMut(&Supervisor) -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        s.step(Some(Duration::from_millis(5)));
        if f(s) {
            return true;
        }
    }
    false
}

#[test]
fn dependent_waits_for_socket_then_starts() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    let sock = w.path().join("a.sock");
    let marker = w.path().join("b.saw_socket");
    put(d.path(), "a.toml", &format!("name='a'\nexec=['/bin/sleep','30']\nready_socket='{}'\n", sock.display()));
    put(
        d.path(),
        "b.toml",
        &format!("name='b'\nexec=['/bin/sh','-c','test -S {} && touch {}']\nafter=['a']\n", sock.display(), marker.display()),
    );
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    // Con a arrancando y sin socket, b no debe haberse lanzado.
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_millis(150) {
        s.step(Some(Duration::from_millis(5)));
    }
    assert!(matches!(s.state_of("a"), Some(State::Starting { .. })), "{:?}", s.status());
    assert_eq!(s.state_of("b"), Some(&State::Waiting));
    // Aparece el socket: a pasa a lista y b se lanza y ve el socket.
    let _l = UnixListener::bind(&sock).unwrap();
    assert!(run_until(&mut s, 5, |s| s.state_of("b") == Some(&State::Done)), "{:?}", s.status());
    assert!(marker.exists());
    assert!(matches!(s.state_of("a"), Some(State::Running { .. })));
    // limpieza: mata a (sleep)
    if let Some(State::Running { pid }) = s.state_of("a") {
        unsafe { libc::kill(*pid, libc::SIGKILL) };
    }
}

#[test]
fn on_failure_restarts_then_gives_up() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    put(d.path(), "f.toml", "name='f'\nexec=['/bin/sh','-c','exit 3']\nrestart='on-failure'\nrestart_delay_ms=1\n");
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    assert!(run_until(&mut s, 10, |s| matches!(s.state_of("f"), Some(State::Failed(_)))), "{:?}", s.status());
    let st = s.status();
    assert!(st[0].1.contains("demasiados reinicios"), "{st:?}");
}

#[test]
fn oneshot_ok_satisfies_dependants_and_failure_blocks_them() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    let ok = w.path().join("ok");
    put(d.path(), "init.toml", "name='init'\nexec=['/bin/true']\n");
    put(d.path(), "bad.toml", "name='bad'\nexec=['/bin/false']\n");
    put(d.path(), "after-ok.toml", &format!("name='after-ok'\nexec=['/usr/bin/touch','{}']\nafter=['init']\n", ok.display()));
    put(d.path(), "after-bad.toml", "name='after-bad'\nexec=['/bin/true']\nafter=['bad']\n");
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    assert!(run_until(&mut s, 5, |s| s.state_of("after-ok") == Some(&State::Done)), "{:?}", s.status());
    assert!(ok.exists());
    assert!(run_until(&mut s, 5, |s| matches!(s.state_of("after-bad"), Some(State::Failed(_)))), "{:?}", s.status());
    assert!(matches!(s.state_of("bad"), Some(State::Failed(_))));
}

#[test]
fn not_ready_in_time_is_killed_and_blocks_dependants() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    put(
        d.path(),
        "slow.toml",
        &format!("name='slow'\nexec=['/bin/sleep','30']\nready_socket='{}'\nready_timeout_ms=100\n", w.path().join("nunca").display()),
    );
    put(d.path(), "dep.toml", "name='dep'\nexec=['/bin/true']\nafter=['slow']\n");
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    assert!(run_until(&mut s, 5, |s| matches!(s.state_of("slow"), Some(State::Failed(_)))), "{:?}", s.status());
    assert!(run_until(&mut s, 5, |s| matches!(s.state_of("dep"), Some(State::Failed(_)))), "{:?}", s.status());
}

#[test]
fn missing_binary_fails_without_retry_loop() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    put(d.path(), "m.toml", "name='m'\nexec=['/no/existe']\nrestart='always'\n");
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    assert!(run_until(&mut s, 3, |s| matches!(s.state_of("m"), Some(State::Failed(_)))), "{:?}", s.status());
}

#[test]
fn always_restarts_even_on_success_and_backoff_grows() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    let count = w.path().join("n");
    put(
        d.path(),
        "r.toml",
        &format!("name='r'\nexec=['/bin/sh','-c','echo x >> {}']\nrestart='always'\nrestart_delay_ms=5\n", count.display()),
    );
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    // Se reinicia varias veces y acaba abandonada (más de 5 en la ventana).
    assert!(run_until(&mut s, 20, |s| matches!(s.state_of("r"), Some(State::Failed(_)))), "{:?}", s.status());
    let n = std::fs::read_to_string(&count).unwrap().lines().count();
    assert!((5..=7).contains(&n), "ejecuciones: {n}");
}

#[test]
fn children_do_not_inherit_env_and_logs_go_to_file() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    put(
        d.path(),
        "e.toml",
        "name='e'\nexec=['/bin/sh','-c','echo \"P=$PATH V=$FOO H=${HOME:-vacio}\"; echo err >&2']\n[env]\nFOO='bar'\n",
    );
    unsafe { std::env::set_var("HOME", "/root-secret") };
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    assert!(run_until(&mut s, 5, |s| s.state_of("e") == Some(&State::Done)));
    let log = std::fs::read_to_string(w.path().join("log/e.log")).unwrap();
    assert!(log.contains("P=/usr/bin:/bin V=bar H=vacio"), "{log}");
    assert!(log.contains("err"));
}

#[test]
fn children_start_in_their_own_session_with_clean_signal_mask() {
    let d = tempfile::tempdir().unwrap();
    let w = tempfile::tempdir().unwrap();
    // SigBlk de /proc/self/status debe ser 0; sid == pid
    put(
        d.path(),
        "m.toml",
        "name='m'\nexec=['/bin/sh','-c','grep SigBlk /proc/self/status; ps -o sid=,pid= -p $$']\n",
    );
    let (mut s, _) = sup(d.path(), &w.path().join("log"));
    // bloquear SIGCHLD aquí imita a PID 1: los hijos no deben heredarlo
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCHLD);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    assert!(run_until(&mut s, 5, |s| s.state_of("m") == Some(&State::Done)));
    let log = std::fs::read_to_string(w.path().join("log/m.log")).unwrap();
    assert!(log.contains("SigBlk:\t0000000000000000"), "{log}");
    let nums: Vec<&str> = log.lines().last().unwrap().split_whitespace().collect();
    assert_eq!(nums[0], nums[1], "sid != pid: {log}");
}
