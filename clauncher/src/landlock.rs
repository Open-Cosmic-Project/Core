//! Landlock por syscalls crudas (sin crates extra). Funciona con cualquier ABI del kernel:
//! los derechos que el kernel no conoce simplemente no se manejan.

use crate::{Result, bail, os_err};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

const SYS_CREATE_RULESET: libc::c_long = 444;
const SYS_ADD_RULE: libc::c_long = 445;
const SYS_RESTRICT_SELF: libc::c_long = 446;

const CREATE_VERSION: u32 = 1 << 0;
const RULE_PATH_BENEATH: u32 = 1;

pub mod fs {
    pub const EXECUTE: u64 = 1 << 0;
    pub const WRITE_FILE: u64 = 1 << 1;
    pub const READ_FILE: u64 = 1 << 2;
    pub const READ_DIR: u64 = 1 << 3;
    pub const REMOVE_DIR: u64 = 1 << 4;
    pub const REMOVE_FILE: u64 = 1 << 5;
    pub const MAKE_CHAR: u64 = 1 << 6;
    pub const MAKE_DIR: u64 = 1 << 7;
    pub const MAKE_REG: u64 = 1 << 8;
    pub const MAKE_SOCK: u64 = 1 << 9;
    pub const MAKE_FIFO: u64 = 1 << 10;
    pub const MAKE_BLOCK: u64 = 1 << 11;
    pub const MAKE_SYM: u64 = 1 << 12;
    pub const REFER: u64 = 1 << 13; // ABI 2
    pub const TRUNCATE: u64 = 1 << 14; // ABI 3
    pub const IOCTL_DEV: u64 = 1 << 15; // ABI 5

    pub const ABI1: u64 = (1 << 13) - 1;
    /// Lo único que tiene sentido sobre un archivo que no es directorio.
    pub const FILE_ONLY: u64 = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV;

    pub const RO: u64 = READ_FILE | READ_DIR;
    pub const RX: u64 = RO | EXECUTE;
}

const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Versión de la ABI de Landlock que soporta este kernel.
pub fn abi_version() -> Result<u32> {
    let r = unsafe { libc::syscall(SYS_CREATE_RULESET, std::ptr::null::<RulesetAttr>(), 0usize, CREATE_VERSION) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::ENOSYS) => bail!("este kernel no tiene Landlock (CONFIG_SECURITY_LANDLOCK)"),
            Some(libc::EOPNOTSUPP) => bail!("Landlock está compilado pero desactivado (revisa lsm= en la línea de comandos del kernel)"),
            _ => bail!("landlock_create_ruleset: {e}"),
        }
    }
    Ok(r as u32)
}

/// Derechos de sistema de archivos que existen en esa ABI.
pub fn fs_rights_for_abi(abi: u32) -> u64 {
    let mut m = fs::ABI1;
    if abi >= 2 {
        m |= fs::REFER;
    }
    if abi >= 3 {
        m |= fs::TRUNCATE;
    }
    if abi >= 5 {
        m |= fs::IOCTL_DEV;
    }
    m
}

pub struct Ruleset {
    fd: OwnedFd,
    handled_fs: u64,
}

impl Ruleset {
    /// `deny_net`: niega bind/connect TCP (ABI ≥ 4). Siempre aísla sockets abstractos y señales hacia
    /// fuera del dominio (ABI ≥ 6).
    pub fn new(deny_net: bool) -> Result<Self> {
        let abi = abi_version()?;
        let handled_fs = fs_rights_for_abi(abi);
        let attr = RulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: if deny_net && abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 },
            scoped: if abi >= 6 { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 },
        };
        let size = if abi >= 6 { 24 } else if abi >= 4 { 16 } else { 8 };
        let fd = unsafe { libc::syscall(SYS_CREATE_RULESET, &attr as *const RulesetAttr, size as usize, 0u32) };
        if fd < 0 {
            return Err(os_err("landlock_create_ruleset"));
        }
        Ok(Ruleset { fd: unsafe { OwnedFd::from_raw_fd(fd as i32) }, handled_fs })
    }

    /// Concede `access` bajo `path`. Devuelve `false` si la ruta no existe (se omite sin error).
    pub fn allow(&mut self, path: &Path, access: u64) -> Result<bool> {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| crate::Error(format!("ruta con NUL: {path:?}")))?;
        let raw = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if raw < 0 {
            let e = std::io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::ENOTDIR) => Ok(false),
                _ => Err(crate::Error(format!("no se pudo abrir {}: {e}", path.display()))),
            };
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } < 0 {
            return Err(os_err("fstat"));
        }
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let mut a = access & self.handled_fs;
        if !is_dir {
            a &= fs::FILE_ONLY;
        }
        if a == 0 {
            return Ok(true);
        }
        let rule = PathBeneath { allowed_access: a, parent_fd: fd.as_raw_fd() };
        let r = unsafe { libc::syscall(SYS_ADD_RULE, self.fd.as_raw_fd(), RULE_PATH_BENEATH, &rule as *const PathBeneath, 0u32) };
        if r < 0 {
            return Err(os_err(&format!("landlock_add_rule({})", path.display())));
        }
        Ok(true)
    }

    /// Derechos completos (para la carpeta de datos y /tmp).
    pub fn all(&self) -> u64 {
        self.handled_fs
    }

    /// Activa la restricción en este hilo y todos los descendientes. Exige `no_new_privs` previo.
    pub fn restrict(self) -> Result<()> {
        let r = unsafe { libc::syscall(SYS_RESTRICT_SELF, self.fd.as_raw_fd(), 0u32) };
        if r < 0 {
            return Err(os_err("landlock_restrict_self"));
        }
        Ok(())
    }
}
