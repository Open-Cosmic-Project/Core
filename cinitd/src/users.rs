//! Usuario de sesión: lectura mínima de /etc/passwd y /etc/group, directorios del usuario y bajada de privilegios.
//!
//! No hay `su` ni binarios setuid: PID 1 (root) arranca la sesión ya como el usuario. Subir a root solo se hace
//! con `sudo` (cauthd + PIN), que exige pertenecer al grupo `admin`.

use std::ffi::CString;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path};

/// Archivo que dice qué usuario lleva la sesión de tty5. Si no existe, la sesión sigue siendo de root.
pub const SESSION_FILE: &str = "/etc/cosmic/tty5.user";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// Grupo primario primero, luego los suplementarios (sin repetir).
    pub groups: Vec<u32>,
}

pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// Busca `name` en el texto de passwd y reúne sus grupos del texto de group.
pub fn parse(passwd: &str, group: &str, name: &str) -> Result<User, String> {
    if !valid_name(name) {
        return Err(format!("nombre de usuario no válido: {name:?}"));
    }
    let line = passwd
        .lines()
        .find(|l| l.split(':').next() == Some(name))
        .ok_or_else(|| format!("{name} no está en /etc/passwd"))?;
    let f: Vec<&str> = line.split(':').collect();
    if f.len() < 7 {
        return Err(format!("línea de passwd mal formada para {name}"));
    }
    let uid: u32 = f[2].parse().map_err(|_| format!("uid no válido para {name}"))?;
    let gid: u32 = f[3].parse().map_err(|_| format!("gid no válido para {name}"))?;
    if uid == 0 {
        return Err("la sesión de usuario no puede ser uid 0 (para root no hace falta este archivo)".into());
    }
    let home = f[5];
    let p = Path::new(home);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("home no válido para {name}: {home:?}"));
    }
    let mut groups = vec![gid];
    for l in group.lines() {
        let g: Vec<&str> = l.split(':').collect();
        if g.len() < 4 || !g[3].split(',').any(|m| m == name) {
            continue;
        }
        if let Some(id) = g[2].parse::<u32>().ok().filter(|id| !groups.contains(id)) {
            groups.push(id);
        }
    }
    Ok(User { name: name.to_string(), uid, gid, home: home.to_string(), groups })
}

pub fn load(name: &str) -> Result<User, String> {
    let rd = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("no se pudo leer {p}: {e}"));
    parse(&rd("/etc/passwd")?, &rd("/etc/group").unwrap_or_default(), name)
}

/// Usuario de la sesión de tty5 según `SESSION_FILE`. Cualquier problema se avisa y se cae a root: nunca deja
/// el sistema sin shell.
pub fn session_user() -> Option<User> {
    let raw = match std::fs::read_to_string(SESSION_FILE) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            eprintln!("[CinitD] no se pudo leer {SESSION_FILE}: {e}");
            return None;
        }
    };
    match load(raw.trim()) {
        Ok(u) => Some(u),
        Err(e) => {
            eprintln!("[CinitD] {SESSION_FILE}: {e}; la sesión seguirá como root");
            None
        }
    }
}

fn chown(path: &Path, uid: u32, gid: u32) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `c` es un C-string válido durante la llamada.
    if unsafe { libc::chown(c.as_ptr(), uid, gid) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Crea `path` con modo 0700 para el usuario. Si ya existía solo se toca cuando `adopt` (para /run/user/<uid>,
/// que es nuestro); un home que ya existe nunca se cambia de dueño.
fn ensure_private_dir(path: &Path, u: &User, adopt: bool) -> io::Result<()> {
    let existed = path.exists();
    if existed && !adopt {
        return Ok(());
    }
    std::fs::create_dir_all(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    chown(path, u.uid, u.gid)
}

pub fn prepare_dirs(u: &User) -> io::Result<()> {
    ensure_private_dir(Path::new("/run/user"), &User { uid: 0, gid: 0, ..u.clone() }, false)?;
    ensure_private_dir(Path::new(&format!("/run/user/{}", u.uid)), u, true)?;
    ensure_private_dir(Path::new(&u.home), u, false)
}

/// Deja el proceso actual como `u`: grupos, gid y uid (en ese orden) y comprueba que no se puede volver a root.
///
/// # Safety
/// Pensada para `pre_exec` (tras fork): solo llama a funciones seguras para señales asíncronas.
pub unsafe fn drop_privileges(uid: u32, gid: u32, groups: &[libc::gid_t]) -> io::Result<()> {
    let fail = |base: i32| {
        let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        Err(io::Error::from_raw_os_error(base + e))
    };
    // SAFETY: `groups` es un slice válido; el resto son llamadas directas.
    unsafe {
        if libc::setgroups(groups.len(), groups.as_ptr()) < 0 {
            return fail(3000);
        }
        if libc::setgid(gid) < 0 {
            return fail(4000);
        }
        if libc::setuid(uid) < 0 {
            return fail(5000);
        }
        if libc::setuid(0) == 0 {
            return Err(io::Error::from_raw_os_error(6000));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/usr/bin/csh\nange:x:1000:1000:Ange:/home/ange:/usr/bin/csh\nmalo:x:1001\n";
    const GROUP: &str = "root:x:0:\nadmin:x:10:root,ange\nvideo:x:44:ange\notro:x:50:nadie\nange:x:1000:\n";

    #[test]
    fn encuentra_al_usuario_y_sus_grupos() {
        let u = parse(PASSWD, GROUP, "ange").unwrap();
        assert_eq!((u.uid, u.gid, u.home.as_str()), (1000, 1000, "/home/ange"));
        assert_eq!(u.groups, vec![1000, 10, 44], "primario primero, sin repetir, solo donde es miembro");
    }

    #[test]
    fn rechaza_lo_peligroso_o_roto() {
        assert!(parse(PASSWD, GROUP, "root").unwrap_err().contains("uid 0"));
        assert!(parse(PASSWD, GROUP, "nadie").unwrap_err().contains("no está"));
        assert!(parse(PASSWD, GROUP, "malo").unwrap_err().contains("mal formada"));
        for bad in ["", "Ange", "a b", "../x", "-x", "x;y"] {
            assert!(parse(PASSWD, GROUP, bad).is_err(), "{bad:?}");
        }
        let rel = "u:x:1000:1000::relativo:/bin/sh\n";
        assert!(parse(rel, "", "u").is_err());
        let up = "u:x:1000:1000::/home/../etc:/bin/sh\n";
        assert!(parse(up, "", "u").is_err());
        let uid = "u:x:abc:1000::/home/u:/bin/sh\n";
        assert!(parse(uid, "", "u").is_err());
    }

    #[test]
    fn sin_archivo_de_grupos_solo_queda_el_primario() {
        let u = parse(PASSWD, "", "ange").unwrap();
        assert_eq!(u.groups, vec![1000]);
    }

    #[test]
    fn el_home_existente_no_se_toca_y_el_run_si_se_adopta() {
        let base = std::env::temp_dir().join(format!("cinitd-users-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let me = unsafe { (libc::getuid(), libc::getgid()) };
        let u = User { name: "x".into(), uid: me.0, gid: me.1, home: String::new(), groups: vec![me.1] };
        let nuevo = base.join("nuevo");
        ensure_private_dir(&nuevo, &u, false).unwrap();
        assert_eq!(std::fs::metadata(&nuevo).unwrap().permissions().mode() & 0o777, 0o700);
        let existente = base.join("existente");
        std::fs::create_dir(&existente).unwrap();
        std::fs::set_permissions(&existente, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&existente, &u, false).unwrap();
        assert_eq!(std::fs::metadata(&existente).unwrap().permissions().mode() & 0o777, 0o755, "un home que ya existe no se toca");
        ensure_private_dir(&existente, &u, true).unwrap();
        assert_eq!(std::fs::metadata(&existente).unwrap().permissions().mode() & 0o777, 0o700, "el run dir sí se adopta");
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// Como root: un hijo baja a otro uid, ve sus grupos y ya no puede volver a root.
    #[test]
    fn bajar_privilegios_es_definitivo() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("SALTADA: requiere root");
            return;
        }
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = unsafe {
                match drop_privileges(30033, 30033, &[30033, 10]) {
                    Err(_) => 10,
                    Ok(()) => {
                        let mut g = [0 as libc::gid_t; 8];
                        let n = libc::getgroups(8, g.as_mut_ptr());
                        let ok = libc::getuid() == 30033
                            && libc::geteuid() == 30033
                            && libc::getgid() == 30033
                            && n == 2
                            && g[..2].contains(&10)
                            && libc::setuid(0) < 0;
                        if ok { 0 } else { 11 }
                    }
                }
            };
            unsafe { libc::_exit(code) };
        }
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "estado del hijo: {st}");
    }
}
