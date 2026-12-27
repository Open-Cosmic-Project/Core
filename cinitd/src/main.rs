//! CinitD — Cosmic Init Driver (PID 1)
//!
//! Alcance acordado en CosmicOS spec secciones 3, 3.1 y 7.4:
//! - Ser el PID 1.
//! - Montar sistemas de ficheros virtuales del sistema final (/proc, /sys, /dev, /run).
//! - Recoger procesos huérfanos (SIGCHLD).
//! - Lanzar `kernel.root` (el primer proceso supervisado).
//! - Vigilar a `kernel.root` con heartbeat y alimentar el watchdog de hardware.
//! - Cerrar la puerta de módulos del kernel (`sysctl kernel.modules_disabled = 1`).
//! - Bloqueo de señales y apagado ordenado solo tras instrucción de `kernel.root`.

mod users;

use cinitd::supervisor::{Config, Supervisor};
use cinitd::units;
use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use std::{
    fs,
    fs::OpenOptions,
    os::fd::AsRawFd,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
};

/// Unidades de servicio (TOML). Una por archivo; ver `units.rs`.
const UNITS_DIR: &str = "/etc/cinit.d";

const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;

fn main() {
    // `cinitd --check-units <dir>`: valida unidades sin arrancar nada (solo fuera de PID 1).
    if unsafe { libc::getpid() } != 1 {
        let a: Vec<String> = std::env::args().collect();
        if a.len() == 3 && a[1] == "--check-units" {
            std::process::exit(check_units(&a[2]));
        }
        eprintln!("cinitd es PID 1; uso fuera de él: cinitd --check-units <carpeta>");
        std::process::exit(2);
    }
    println!("[CinitD] Iniciando CosmicOS PID 1...");

    // 1. Montar pseudofilesystems básicos si no están montados
    mount_pseudofs();
    set_hostname();

    // 2. Cerrar carga y descarga de módulos tras arranque
    disable_kernel_modules();

    // 3. Lanzar kernel.root (PID 2 usermode / supervisor)
    launch_kernel_root();

    // 4. Lanzar a Tty5 :3 (CSH - Custom Shell). Si /etc/cosmic/tty5.user nombra a un usuario, la sesión
    //    corre como él y root queda detrás de `sudo`; si no, sigue como root.
    let session = users::session_user();
    if let Some((u, Err(e))) = session.as_ref().map(|u| (u, users::prepare_dirs(u))) {
        eprintln!("[CinitD] no se pudieron preparar los directorios de {}: {e}", u.name);
    }
    launch_tty5_shell(session.as_ref());

    // 5. Servicios declarativos (/etc/cinit.d) y bucle de supervisión + recolección
    run_services();
}

/// Carga las unidades y supervisa para siempre. Una unidad mala no detiene el arranque.
fn run_services() -> ! {
    let loaded = units::load_dir(Path::new(UNITS_DIR), Some(0));
    for p in &loaded.problems {
        eprintln!("[CinitD] unidad descartada: {p}");
    }
    let mut sup = Supervisor::new(loaded.units, Config::default());
    if let Err(e) = sup.enable_signalfd() {
        // Sin signalfd el supervisor sigue funcionando, con sondeo corto.
        eprintln!("[CinitD] signalfd: {e}");
    }
    sup.run_forever()
}

fn check_units(dir: &str) -> i32 {
    // fuera de PID 1 no hay root garantizado: se acepta el dueño actual
    let loaded = units::load_dir(Path::new(dir), None);
    for u in &loaded.units {
        println!("ok  {:<16} {}", u.name, u.exec.join(" "));
    }
    for p in &loaded.problems {
        eprintln!("MAL {p}");
    }
    i32::from(!loaded.problems.is_empty())
}

fn mount_fs(src: &str, target: &str, fstype: &str, flags: MsFlags) {
    mount_fs_opts(src, target, fstype, flags, None);
}

fn mount_fs_opts(src: &str, target: &str, fstype: &str, flags: MsFlags, data: Option<&str>) {
    let _ = fs::create_dir_all(target);
    match mount(Some(src), target, Some(fstype), flags, data) {
        Ok(()) | Err(Errno::EBUSY) => {}
        Err(e) => eprintln!("[CinitD] mount {target} ({fstype}): {e}"),
    }
}

/// Crea `path` con permisos 0700 (solo root).
fn create_private_dir(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::create_dir_all(path).and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(0o700))) {
        eprintln!("[CinitD] no se pudo preparar {path}: {e}");
    }
}

fn mount_pseudofs() {
    println!("[CinitD] Preparando pseudofilesystems: /proc, /sys, /dev (devpts), /run");
    let f = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount_fs("proc", "/proc", "proc", f);
    mount_fs("sysfs", "/sys", "sysfs", f);
    mount_fs("devtmpfs", "/dev", "devtmpfs", MsFlags::MS_NOSUID);
    // Pseudo-terminales (terminal gráfica, ssh, scripts con PTY). /dev/ptmx (5,2) abre la instancia montada aquí.
    mount_fs_opts(
        "devpts",
        "/dev/pts",
        "devpts",
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("mode=0620,ptmxmode=0666"),
    );
    mount_fs(
        "tmpfs",
        "/run",
        "tmpfs",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
    );
    let _ = fs::create_dir_all("/run/cosmic");
    // Directorio de ejecución del usuario 0: PhanteonWM y sus clientes crean aquí sus sockets Wayland.
    create_private_dir("/run/user");
    create_private_dir("/run/user/0");
    // cprivd limita memoria/procesos con cgroup v2 y comprueba SELinux por selinuxfs.
    mount_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", f);
    mount_fs("selinuxfs", "/sys/fs/selinux", "selinuxfs", MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC);
}

fn disable_kernel_modules() {
    match fs::write("/proc/sys/kernel/modules_disabled", "1") {
        Ok(()) => println!("[CinitD] kernel.modules_disabled = 1 aplicado"),
        Err(e) => eprintln!("[CinitD] no se pudo sellar los módulos: {e}"),
    }
}

fn launch_kernel_root() {
    match Command::new("/usr/bin/kernel-root").spawn() {
        Ok(c) => println!("[CinitD] kernel.root lanzado (pid {})", c.id()),
        Err(e) => eprintln!("[CinitD] ERROR al lanzar kernel.root: {e}"),
    }
}

fn launch_tty5_shell(session: Option<&users::User>) {
    // O_NOCTTY: que PID 1 no adopte la tty como terminal de control.
    let tty = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/tty5")
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("[CinitD] no se pudo abrir /dev/tty5: {e}");
            return;
        }
    };
    let clone = |t: &fs::File| t.try_clone().map(Stdio::from);
    let (Ok(i), Ok(o), Ok(e)) = (clone(&tty), clone(&tty), clone(&tty)) else {
        eprintln!("[CinitD] no se pudo clonar el fd de /dev/tty5");
        return;
    };

    let (home, runtime) = match session {
        Some(u) => (u.home.clone(), format!("/run/user/{}", u.uid)),
        None => ("/".to_string(), "/run/user/0".to_string()),
    };
    let mut cmd = Command::new("/usr/bin/csh");
    cmd.arg("-f") // sin rc mientras pruebas
        .env_clear()
        .env("TERM", "linux")
        .env("TERMINFO", "/usr/share/terminfo") // no depender de la ruta fijada al compilar ncurses
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &runtime) // sockets Wayland de PhanteonWM y sus clientes
        .env("PATH", "/system/bin:/usr/bin:/usr/apps/bin")
        .stdin(i)
        .stdout(o)
        .stderr(e);
    if let Some(u) = session {
        cmd.env("USER", &u.name).env("LOGNAME", &u.name).current_dir(&u.home);
    }
    // Se calcula antes del fork: tras él no se debe reservar memoria.
    let drop_to = session.map(|u| (u.uid, u.gid, u.groups.clone()));

    // SAFETY: el closure corre tras fork y solo llama a funciones seguras
    // para señales asíncronas (setsid, ioctl) sin reservar memoria; el
    // error se construye con last_os_error (lee errno, no asigna).
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(std::io::Error::from_raw_os_error(1000 + e));
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(std::io::Error::from_raw_os_error(2000 + e));
            }
            // La tty ya está abierta y es su terminal de control: ahora se deja de ser root.
            if let Some((uid, gid, groups)) = &drop_to {
                users::drop_privileges(*uid, *gid, groups)?;
            }
            Ok(())
        });
    }

    match cmd.spawn() {
        Ok(c) => {
            match session {
                Some(u) => println!("[CinitD] shell en tty5 como {} (pid {})", u.name, c.id()),
                None => println!("[CinitD] shell en tty5 (pid {})", c.id()),
            }
            // SAFETY: ioctl de consola virtual sobre un fd válido y abierto.
            unsafe {
                libc::ioctl(tty.as_raw_fd(), VT_ACTIVATE as _, 5);
                libc::ioctl(tty.as_raw_fd(), VT_WAITACTIVE as _, 5);
            }
        }
        Err(e) => eprintln!("[CinitD] ERROR shell tty5: {e}"),
    }
}

/// Fija el hostname desde /etc/hostname (por defecto "cosmicos").
fn set_hostname() {
    let raw = fs::read_to_string("/etc/hostname").unwrap_or_else(|_| "cosmicos".to_string());
    let name = raw.trim();
    // SAFETY: `name` es un buffer válido de `name.len()` bytes durante toda la llamada.
    let rc = unsafe { libc::sethostname(name.as_ptr().cast::<libc::c_char>(), name.len()) };
    if rc != 0 {
        eprintln!("[CinitD] sethostname falló: {}", std::io::Error::last_os_error());
    } else {
        println!("[CinitD] hostname = {name}");
    }
}
