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

use nix::errno::Errno;
use nix::mount::{MsFlags, mount};
use nix::sys::wait::waitpid;
use nix::unistd::Pid;
use std::{
    fs,
    fs::OpenOptions,
    os::fd::AsRawFd,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    process::{Command, Stdio},
    time::Duration,
};

const VT_ACTIVATE: u64 = 0x5606;
const VT_WAITACTIVE: u64 = 0x5607;

fn main() {
    println!("[CinitD] Iniciando CosmicOS PID 1...");

    // 1. Montar pseudofilesystems básicos si no están montados
    mount_pseudofs();

    // 2. Cerrar carga y descarga de módulos tras arranque
    disable_kernel_modules();

    // 3. Lanzar kernel.root (PID 2 usermode / supervisor)
    launch_kernel_root();

    // 4. Debug
    debug_spawn_matrix();

    // 4. Lanzar a Tty5 :3 (CSH - Custom Shell)
    launch_tty5_shell();

    // 5. Bucle principal de init (reaping de huérfanos y heartbeat de watchdog)
    run_init_loop();
}

fn mount_fs(src: &str, target: &str, fstype: &str, flags: MsFlags) {
    let _ = fs::create_dir_all(target);
    match mount(Some(src), target, Some(fstype), flags, None::<&str>) {
        Ok(()) | Err(Errno::EBUSY) => {}
        Err(e) => eprintln!("[CinitD] mount {target} ({fstype}): {e}"),
    }
}

fn mount_pseudofs() {
    println!("[CinitD] Preparando pseudofilesystems: /proc, /sys, /dev, /run");
    let f = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount_fs("proc", "/proc", "proc", f);
    mount_fs("sysfs", "/sys", "sysfs", f);
    mount_fs("devtmpfs", "/dev", "devtmpfs", MsFlags::MS_NOSUID);
    mount_fs(
        "tmpfs",
        "/run",
        "tmpfs",
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
    );
    let _ = fs::create_dir_all("/run/cosmic");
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

fn launch_tty5_shell() {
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

    let mut cmd = Command::new("/system/bin/csh");
    cmd.arg("-f") // sin rc mientras pruebas
        .env_clear()
        .env("TERM", "linux")
        .env("HOME", "/")
        .env("PATH", "/system/bin:/usr/bin")
        .stdin(i)
        .stdout(o)
        .stderr(e);

    // SAFETY: el closure corre tras fork y solo llama a funciones seguras
    // para señales asíncronas (setsid, ioctl) sin reservar memoria; el
    // error se construye con last_os_error (lee errno, no asigna).
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(std::io::Error::from_raw_os_error(1000 + e));
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(std::io::Error::from_raw_os_error(2000 + e));
            }
            Ok(())
        });
    }

    match cmd.spawn() {
        Ok(c) => {
            println!("[CinitD] shell en tty5 (pid {})", c.id());
            // SAFETY: ioctl de consola virtual sobre un fd válido y abierto.
            unsafe {
                libc::ioctl(tty.as_raw_fd(), VT_ACTIVATE as _, 5);
                libc::ioctl(tty.as_raw_fd(), VT_WAITACTIVE as _, 5);
            }
        }
        Err(e) => eprintln!("[CinitD] ERROR shell tty5: {e}"),
    }
}

fn run_init_loop() -> ! {
    println!("[CinitD] Init listo. Bucle de supervisión y recolección activo.");
    loop {
        match waitpid(Pid::from_raw(-1), None) {
            Ok(st) => println!("[CinitD] hijo terminado: {st:?}"),
            Err(Errno::EINTR) => {}
            Err(e) => {
                if e != Errno::ECHILD {
                    eprintln!("[CinitD] waitpid: {e}");
                }
                std::thread::sleep(Duration::from_secs(1)); // PID 1 nunca sale
            }
        }
    }
}

fn debug_spawn_matrix() {
    let csh = "/system/bin/csh";
    let report = |name: &str, r: std::io::Result<std::process::Child>| match r {
        Ok(c) => println!("[dbg] {name}: OK pid {}", c.id()),
        Err(e) => println!("[dbg] {name}: ERR {e}"),
    };

    report(
        "A plano",
        Command::new(csh).args(["-f", "-c", "true"]).spawn(),
    );

    report(
        "B env_clear",
        Command::new(csh)
            .args(["-f", "-c", "true"])
            .env_clear()
            .env("TERM", "linux")
            .spawn(),
    );

    if let Ok(tty) = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/tty5")
    {
        report(
            "C stdio tty5",
            Command::new(csh)
                .args(["-f", "-c", "true"])
                .stdin(tty.try_clone().unwrap())
                .stdout(tty.try_clone().unwrap())
                .stderr(tty.try_clone().unwrap())
                .spawn(),
        );
    }

    let mut d = Command::new(csh);
    d.args(["-f", "-c", "true"]);
    // SAFETY: solo setsid() tras fork, async-signal-safe.
    unsafe {
        d.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    report("D setsid", d.spawn());
}
