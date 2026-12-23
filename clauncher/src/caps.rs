//! `no_new_privs` y capabilities en cero.

use crate::{Result, os_err};

const PR_CAPBSET_READ: libc::c_int = 23;
const PR_CAPBSET_DROP: libc::c_int = 24;
const PR_SET_SECUREBITS: libc::c_int = 28;
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_CAP_AMBIENT: libc::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;

/// NOROOT, NO_SETUID_FIXUP, KEEP_CAPS y NO_CAP_AMBIENT_RAISE, cada uno con su candado.
const SECUREBITS: libc::c_ulong = 0x1 | 0x2 | 0x4 | 0x8 | 0x20 | 0x40 | 0x80;

pub fn set_no_new_privs() -> Result<()> {
    if unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) } < 0 {
        return Err(os_err("prctl(PR_SET_NO_NEW_PRIVS)"));
    }
    Ok(())
}

/// Deja el proceso sin ninguna capability, sin poder recuperarla (ni siquiera ejecutando un binario de root).
pub fn drop_all() -> Result<()> {
    if unsafe { libc::prctl(PR_SET_SECUREBITS, SECUREBITS, 0, 0, 0) } < 0 {
        return Err(os_err("prctl(PR_SET_SECUREBITS)"));
    }
    let mut cap = 0;
    while unsafe { libc::prctl(PR_CAPBSET_READ, cap as libc::c_ulong, 0, 0, 0) } >= 0 {
        if unsafe { libc::prctl(PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) } < 0 {
            return Err(os_err(&format!("prctl(PR_CAPBSET_DROP, {cap})")));
        }
        cap += 1;
    }
    if unsafe { libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) } < 0 {
        return Err(os_err("prctl(PR_CAP_AMBIENT_CLEAR_ALL)"));
    }
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let hdr = Header { version: 0x2008_0522, pid: 0 };
    let data = [Data { effective: 0, permitted: 0, inheritable: 0 }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &hdr as *const Header, data.as_ptr()) } < 0 {
        return Err(os_err("capset"));
    }
    Ok(())
}
