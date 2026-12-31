//! Lanzamiento: crea los namespaces, instala el supervisor (PID 1 del namespace), aplica Landlock,
//! `no_new_privs` y capabilities en cero, y hace `execve` del programa.
//!
//! Procesos: `clauncher` (fuera) → init del namespace (reenvía señales y recoge zombis) → programa.

use crate::{Error, Result, bail, caps, landlock, os_err, policy, spec};
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

#[derive(Debug, Clone)]
pub struct Options {
    pub root: PathBuf,
    pub home: Option<PathBuf>,
    pub allow_root: bool,
    pub args: Vec<OsString>,
}

impl Default for Options {
    fn default() -> Self {
        Options { root: PathBuf::from("/"), home: None, allow_root: false, args: vec![] }
    }
}

/// ¿Existen objetos IPC que aislar? Sin SysV IPC ni colas POSIX en el kernel (`CONFIG_SYSVIPC` y
/// `CONFIG_POSIX_MQUEUE` apagados) no hay nada compartido entre procesos y el namespace IPC ni siquiera existe.
pub fn ipc_needed() -> bool {
    Path::new("/proc/sysvipc").exists() || Path::new("/proc/sys/fs/mqueue").exists()
}

/// Banderas de `unshare`. `ipc`: si hay objetos IPC que aislar (ver `ipc_needed`).
pub fn namespace_flags(euid: u32, network: bool, ipc: bool) -> libc::c_int {
    let mut f = libc::CLONE_NEWNS | libc::CLONE_NEWUTS | libc::CLONE_NEWPID | libc::CLONE_NEWCGROUP;
    if ipc {
        f |= libc::CLONE_NEWIPC;
    }
    if !network {
        f |= libc::CLONE_NEWNET;
    }
    if euid != 0 {
        f |= libc::CLONE_NEWUSER;
    }
    f
}

fn host_from_process(home: Option<&Path>) -> Result<policy::Host> {
    let vars: BTreeMap<String, String> = std::env::vars().collect();
    let home = match home {
        Some(h) => h.to_path_buf(),
        None => match vars.get("HOME") {
            Some(h) if h.starts_with('/') => PathBuf::from(h),
            _ => bail!("no se sabe cuál es tu carpeta personal: define HOME o pasa --home"),
        },
    };
    if !home.is_absolute() {
        bail!("--home debe ser una ruta absoluta");
    }
    let cwd = std::env::current_dir().ok();
    Ok(policy::Host { home, vars, cwd, hw: policy::discover_hardware(Path::new("/sys")) })
}

fn load_policy(id: &str, opts: &Options) -> Result<(spec::LaunchSpec, policy::Policy)> {
    let sp = spec::load(&opts.root, id)?;
    let host = host_from_process(opts.home.as_deref())?;
    let pol = policy::build(&sp, &opts.root, &host);
    Ok((sp, pol))
}

/// Texto con lo que se aplicaría, sin tocar nada.
pub fn explain(id: &str, opts: &Options) -> Result<String> {
    let (sp, pol) = load_policy(id, opts)?;
    let mut o = String::new();
    let kind = if sp.kind == spec::Kind::App { "app" } else { "tool" };
    o += &format!("{} {} ({kind}, clase {})\n", sp.id, sp.version, sp.class);
    o += &format!("ejecutable: {}\n", sp.install_dir.join(&sp.entry).display());
    let perms: Vec<_> = sp.permissions.iter().map(|p| p.name()).collect();
    o += &format!("permisos concedidos: {}\n", if perms.is_empty() { "ninguno".into() } else { perms.join(", ") });
    if !sp.pending.is_empty() {
        o += &format!("declarados pero aún sin implementar (NO concedidos): {}\n", sp.pending.join(", "));
    }
    if !sp.unknown.is_empty() {
        o += &format!("permisos desconocidos (NO concedidos): {}\n", sp.unknown.join(", "));
    }
    o += &format!("bibliotecas: {}\n", if sp.libs.is_empty() { "ninguna".into() } else { sp.libs.join(", ") });
    o += &format!("red: {}\n", if pol.network { "la del sistema" } else { "namespace vacío y TCP denegado" });
    o += &format!("carpeta de datos: {}\n", pol.data_dir.display());
    o += &format!("arranca en: {}\n", pol.start_dir.display());
    if let Some(h) = &pol.storage_home {
        o += &format!("storage: toda {} en lectura y escritura; los datos de las demás apps ({}/.var/capps/*) quedan ocultos\n", h.display(), h.display());
    }
    for (title, list) in [("leer y ejecutar", &pol.exec_ro), ("solo leer", &pol.ro), ("leer y escribir", &pol.rw), ("dispositivos", &pol.dev)] {
        o += &format!("{title}:\n");
        for p in list {
            o += &format!("  {}\n", p.display());
        }
    }
    Ok(o)
}

// ---------------------------------------------------------------- lanzamiento

pub fn run(id: &str, opts: &Options) -> Result<i32> {
    let (sp, pol) = load_policy(id, opts)?;
    for p in &sp.pending {
        eprintln!("clauncher: aviso: el permiso {p:?} aún no está implementado y no se concede");
    }
    for p in &sp.unknown {
        eprintln!("clauncher: aviso: permiso desconocido {p:?}: no se concede");
    }
    let euid = unsafe { libc::geteuid() };
    if euid == 0 && !opts.allow_root {
        bail!(
            "no se lanzan apps como root. Usa el usuario de sesión (o --allow-root solo para pruebas: Landlock y los namespaces se aplican igual, pero el proceso sigue siendo uid 0)"
        );
    }
    // Falla antes de crear nada si el kernel no puede aplicar la política.
    landlock::abi_version()?;

    // El /tmp de la app es un tmpfs privado y vacío: lo que viva bajo /tmp dejaría de verse.
    for (what, path) in [("el paquete", &sp.install_dir), ("la carpeta de datos", &pol.data_dir)] {
        if path.starts_with("/tmp") {
            bail!("{what} está bajo /tmp ({}), que dentro del sandbox es un tmpfs privado y vacío", path.display());
        }
    }

    let entry = sp.install_dir.join(&sp.entry);
    match std::fs::symlink_metadata(&entry) {
        Ok(m) if m.is_file() && std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0 => {}
        Ok(_) => bail!("{} no es un archivo ejecutable normal (los .sps no admiten enlaces simbólicos)", entry.display()),
        Err(e) => bail!("no se encuentra el ejecutable {}: {e}", entry.display()),
    }

    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&pol.data_dir)?;
    }

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let flags = namespace_flags(euid, pol.network, ipc_needed());
    if unsafe { libc::unshare(flags) } < 0 {
        let e = std::io::Error::last_os_error();
        bail!(
            "no se pudieron crear los namespaces: {e}. ¿El kernel tiene USER_NS/PID_NS/NET_NS y el usuario puede crearlos? (`clauncher doctor` lo comprueba)"
        );
    }
    if euid != 0 {
        write_file("/proc/self/setgroups", "deny")?;
        write_file("/proc/self/uid_map", &format!("{uid} {uid} 1"))?;
        write_file("/proc/self/gid_map", &format!("{gid} {gid} 1"))?;
    }

    // El primer hijo tras unshare(NEWPID) es el PID 1 del namespace.
    block_signals();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(os_err("fork"));
    }
    if pid == 0 {
        init_main(&sp, &pol, &entry, &opts.args);
    }
    FORWARD_TO.store(pid, Ordering::SeqCst);
    install_forwarders();
    unblock_signals();
    Ok(wait_for(pid))
}

fn write_file(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content).map_err(|e| Error(format!("no se pudo escribir {path}: {e}")))
}

fn die(msg: &str) -> ! {
    eprintln!("clauncher: error: {msg}");
    unsafe { libc::_exit(126) }
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("sin NUL")
}

fn mnt(src: &str, tgt: &str, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Result<()> {
    let (s, t) = (cstr(src), cstr(tgt));
    let ft = fstype.map(cstr);
    let d = data.map(cstr);
    let r = unsafe {
        libc::mount(
            s.as_ptr(),
            t.as_ptr(),
            ft.as_ref().map_or(std::ptr::null(), |x| x.as_ptr()),
            flags,
            d.as_ref().map_or(std::ptr::null(), |x| x.as_ptr().cast()),
        )
    };
    if r < 0 {
        return Err(os_err(&format!("mount {tgt}")));
    }
    Ok(())
}

// ---------------------------------------------------------------- señales

static FORWARD_TO: AtomicI32 = AtomicI32::new(0);
const FORWARDED: [libc::c_int; 4] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT];

extern "C" fn forward(sig: libc::c_int) {
    let p = FORWARD_TO.load(Ordering::SeqCst);
    if p > 0 {
        unsafe { libc::kill(p, sig) };
    }
}

fn install_forwarders() {
    for s in FORWARDED {
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward as extern "C" fn(libc::c_int) as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(s, &sa, std::ptr::null_mut());
        }
    }
}

fn sigset() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in FORWARDED {
            libc::sigaddset(&mut set, s);
        }
        set
    }
}

fn block_signals() {
    let set = sigset();
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
}

fn unblock_signals() {
    let set = sigset();
    unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
}

fn decode(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

fn wait_for(pid: i32) -> i32 {
    loop {
        let mut st = 0;
        let r = unsafe { libc::waitpid(pid, &mut st, 0) };
        if r < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return 125;
        }
        return decode(st);
    }
}

// ---------------------------------------------------------------- PID 1 del namespace

fn init_main(sp: &spec::LaunchSpec, pol: &policy::Policy, entry: &Path, args: &[OsString]) -> ! {
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) };
    if let Err(e) = prepare_mounts(&sp.id, pol) {
        die(&e.0);
    }
    install_forwarders();
    block_signals();
    let worker = unsafe { libc::fork() };
    if worker < 0 {
        die("fork del programa falló");
    }
    if worker == 0 {
        unblock_signals();
        worker_main(pol, entry, args);
    }
    FORWARD_TO.store(worker, Ordering::SeqCst);
    unblock_signals();
    // Recoge zombis hasta que termine el programa; al salir el init, el kernel mata lo que quede en el namespace.
    loop {
        let mut st = 0;
        let r = unsafe { libc::waitpid(-1, &mut st, 0) };
        if r < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            unsafe { libc::_exit(125) };
        }
        if r == worker {
            unsafe { libc::_exit(decode(st)) };
        }
    }
}

fn prepare_mounts(id: &str, pol: &policy::Policy) -> Result<()> {
    // Que nada de lo que se monte aquí se propague al sistema.
    mnt("none", "/", None, libc::MS_REC | libc::MS_PRIVATE, None)?;
    mnt("proc", "/proc", Some("proc"), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None)?;
    mnt("tmpfs", "/tmp", Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some("mode=1777,size=256m"))?;
    if let Some(home) = &pol.storage_home {
        hide_other_apps(home, &pol.data_dir, id)?;
    }
    let name = format!("app-{id}");
    let n = &name.as_bytes()[..name.len().min(60)];
    if unsafe { libc::sethostname(n.as_ptr().cast(), n.len()) } < 0 {
        return Err(os_err("sethostname"));
    }
    Ok(())
}

/// `storage` concede `~` entero, pero Landlock no puede excluir una subcarpeta de una carpeta concedida. Por eso, dentro
/// del namespace de montaje, `~/.var/capps` se tapa con un tmpfs vacío y solo se vuelve a montar en él la carpeta de datos
/// de ESTA app (el mismo inodo, así que la regla de escritura de Landlock sobre ella sigue valiendo). Las demás apps
/// dejan de existir para este proceso. Si algo falla, el lanzamiento se aborta: nunca se concede `~` sin taparlas.
fn hide_other_apps(home: &Path, data: &Path, id: &str) -> Result<()> {
    let capps = home.join(".var/capps");
    let tmp_hold = "/tmp/.clauncher-data";
    std::fs::create_dir(tmp_hold).map_err(|e| Error(format!("no se pudo crear {tmp_hold}: {e}")))?;
    let (d, c) = (data.to_string_lossy().into_owned(), capps.to_string_lossy().into_owned());
    // 1) la carpeta de datos propia se guarda en un sitio que no se va a tapar
    mnt(&d, tmp_hold, None, libc::MS_BIND, None)?;
    // 2) tmpfs vacío sobre ~/.var/capps (las demás apps desaparecen)
    mnt("tmpfs", &c, Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, Some("mode=0700,size=1m"))?;
    // 3) la propia vuelve a su sitio
    let own = capps.join(id);
    std::fs::create_dir(&own).map_err(|e| Error(format!("no se pudo crear {}: {e}", own.display())))?;
    mnt(tmp_hold, &own.to_string_lossy(), None, libc::MS_BIND, None)?;
    // 4) el punto de paso temporal se quita
    let t = cstr(tmp_hold);
    if unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) } < 0 {
        return Err(os_err("umount del punto temporal"));
    }
    let _ = std::fs::remove_dir(tmp_hold);
    Ok(())
}

// ---------------------------------------------------------------- el programa

fn worker_main(pol: &policy::Policy, entry: &Path, args: &[OsString]) -> ! {
    unsafe { libc::umask(0o077) };
    if let Err(e) = std::env::set_current_dir(&pol.start_dir) {
        die(&format!("no se pudo entrar a {}: {e}", pol.start_dir.display()));
    }
    if let Err(e) = confine(pol) {
        die(&e.0);
    }
    // Nada de descriptores heredados salvo stdin, stdout y stderr.
    unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    let err = std::process::Command::new(entry).arg0(entry).args(args).env_clear().envs(pol.env.iter().cloned()).exec();
    die(&format!("no se pudo ejecutar {}: {err}", entry.display()))
}

fn confine(pol: &policy::Policy) -> Result<()> {
    caps::set_no_new_privs()?;
    let mut rs = landlock::Ruleset::new(!pol.network)?;
    let all = rs.all();
    use landlock::fs;
    for p in &pol.exec_ro {
        rs.allow(p, fs::RX)?;
    }
    for p in &pol.ro {
        rs.allow(p, fs::RO)?;
    }
    for p in &pol.rw {
        rs.allow(p, all)?;
    }
    for p in &pol.dev {
        rs.allow(p, fs::RO | fs::WRITE_FILE | fs::TRUNCATE | fs::IOCTL_DEV)?;
    }
    rs.restrict()?;
    caps::drop_all()
}

// ---------------------------------------------------------------- doctor

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

fn probe_unshare(flags: libc::c_int) -> bool {
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let ok = unsafe { libc::unshare(flags) } == 0;
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    wait_for(pid) == 0
}

/// Qué ofrece este kernel y este usuario. `ok = false` en algo esencial significa que `run` no funcionará.
pub fn doctor() -> Vec<Check> {
    let mut v = vec![];
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut u) };
    let rel = unsafe { std::ffi::CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned();
    v.push(Check { name: "kernel", ok: true, detail: rel });
    match landlock::abi_version() {
        Ok(a) => v.push(Check { name: "landlock", ok: true, detail: format!("ABI {a}") }),
        Err(e) => v.push(Check { name: "landlock", ok: false, detail: e.0 }),
    }
    let mut ns: Vec<String> = std::fs::read_dir("/proc/self/ns")
        .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
        .unwrap_or_default();
    ns.sort();
    v.push(Check { name: "namespaces del kernel", ok: !ns.is_empty(), detail: ns.join(" ") });

    let root = unsafe { libc::geteuid() } == 0;
    let user = if root { 0 } else { libc::CLONE_NEWUSER };
    for (name, flag) in [
        ("namespace de usuario", libc::CLONE_NEWUSER),
        ("namespace de montaje", libc::CLONE_NEWNS | user),
        ("namespace de PID", libc::CLONE_NEWPID | user),
        ("namespace de red", libc::CLONE_NEWNET | user),
        ("namespace de UTS", libc::CLONE_NEWUTS | user),
        ("namespace de cgroup", libc::CLONE_NEWCGROUP | user),
    ] {
        if flag == libc::CLONE_NEWUSER && root {
            v.push(Check { name, ok: true, detail: "no hace falta como root".into() });
            continue;
        }
        let ok = probe_unshare(flag);
        v.push(Check { name, ok, detail: if ok { "disponible".into() } else { "no se puede crear".into() } });
    }
    let ipc_ok = probe_unshare(libc::CLONE_NEWIPC | user);
    v.push(if ipc_ok {
        Check { name: "namespace de IPC", ok: true, detail: "disponible".into() }
    } else if !ipc_needed() {
        Check { name: "namespace de IPC", ok: true, detail: "no aplica: el kernel no tiene SysV IPC ni colas POSIX, no hay nada que aislar".into() }
    } else {
        Check { name: "namespace de IPC", ok: false, detail: "el kernel tiene objetos IPC pero no permite aislarlos (CONFIG_IPC_NS)".into() }
    });
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sin_ipc_no_se_pide_el_namespace_ipc() {
        let f = namespace_flags(1000, false, false);
        assert_eq!(f & libc::CLONE_NEWIPC, 0);
        let f = namespace_flags(1000, false, true);
        assert_ne!(f & libc::CLONE_NEWIPC, 0);
    }

    #[test]
    fn el_resto_de_namespaces_siempre_se_piden() {
        for ipc in [false, true] {
            let f = namespace_flags(1000, false, ipc);
            for n in [libc::CLONE_NEWNS, libc::CLONE_NEWUTS, libc::CLONE_NEWPID, libc::CLONE_NEWCGROUP, libc::CLONE_NEWNET, libc::CLONE_NEWUSER] {
                assert_ne!(f & n, 0);
            }
        }
    }

    #[test]
    fn red_y_usuario_dependen_del_permiso_y_del_uid() {
        assert_eq!(namespace_flags(1000, true, true) & libc::CLONE_NEWNET, 0, "con permiso de red no se aísla");
        assert_eq!(namespace_flags(0, false, true) & libc::CLONE_NEWUSER, 0, "root no necesita namespace de usuario");
    }
}
