//! `cshim`: el "acceso directo" de una tool instalada con SPS.
//!
//! SPS copia este binario a `/usr/apps/bin/<id>`. Al ejecutarlo como `fastfetch` no hace nada propio:
//! deduce el id de su propio nombre (`argv[0]`) y se reemplaza (`exec`) por
//! `/usr/bin/clauncher run <id> -- <argumentos>`, de modo que la tool corre siempre dentro de su sandbox.
//!
//! Decisiones de seguridad:
//! - la ruta de `clauncher` es absoluta y fija: no se busca en `PATH` ni se puede cambiar por entorno;
//! - el id solo admite letras, números, `.`, `_` y `-`, y no puede empezar por `.` (nada de `/` ni `..`);
//! - `clauncher` vuelve a validar el id contra el manifiesto firmado, así que esto es solo una primera barrera.
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

const CLAUNCHER: &str = "/usr/bin/clauncher";

/// Id de la tool a partir de `argv[0]`; `Err` con el motivo si no es válido.
fn id_from_argv0(argv0: &OsStr) -> Result<String, String> {
    let name = Path::new(argv0).file_name().ok_or("no se pudo deducir el nombre con el que se ejecutó")?;
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b[0] != b'.'
        && b.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'));
    if !ok {
        return Err(format!("{:?} no es un id de paquete válido", name));
    }
    let id = String::from_utf8(b.to_vec()).map_err(|_| "el nombre no es UTF-8".to_string())?;
    if id == "cshim" {
        return Err("cshim no se ejecuta directamente: se instala como /usr/apps/bin/<id>".into());
    }
    Ok(id)
}

/// Argumentos que se pasan a `clauncher` (sin el programa): `run <id> -- <resto>`.
fn plan(argv: &[OsString]) -> Result<Vec<OsString>, String> {
    let id = id_from_argv0(argv.first().ok_or("sin argv[0]")?)?;
    let mut out: Vec<OsString> = vec!["run".into(), id.into(), "--".into()];
    out.extend(argv.iter().skip(1).cloned());
    Ok(out)
}

fn main() {
    let argv: Vec<OsString> = std::env::args_os().collect();
    match plan(&argv) {
        Ok(args) => {
            // `exec` solo vuelve si falla.
            let e = Command::new(CLAUNCHER).args(args).exec();
            eprintln!("cshim: no se pudo ejecutar {CLAUNCHER}: {e}");
            std::process::exit(127);
        }
        Err(m) => {
            eprintln!("cshim: {m}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v(a: &[&str]) -> Vec<OsString> { a.iter().map(OsString::from).collect() }

    #[test]
    fn deduce_el_id_y_conserva_los_argumentos() {
        let p = plan(&v(&["/usr/apps/bin/fastfetch", "-s", "os", "--json"])).unwrap();
        assert_eq!(p, v(&["run", "fastfetch", "--", "-s", "os", "--json"]));
    }

    #[test]
    fn sin_argumentos_adicionales() {
        assert_eq!(plan(&v(&["fastfetch"])).unwrap(), v(&["run", "fastfetch", "--"]));
    }

    #[test]
    fn los_argumentos_con_guiones_y_espacios_pasan_intactos() {
        let p = plan(&v(&["fastfetch", "--", "-x", "a b", ""])).unwrap();
        assert_eq!(p, v(&["run", "fastfetch", "--", "--", "-x", "a b", ""]));
    }

    #[test]
    fn rechaza_ids_raros() {
        for malo in ["", ".oculto", "a b", "a;b", "$(x)", "..", "a\nb"] {
            assert!(id_from_argv0(OsStr::new(malo)).is_err(), "{malo:?}");
        }
    }

    #[test]
    fn no_se_ejecuta_como_cshim() {
        assert!(plan(&v(&["/usr/libexec/sps/cshim"])).is_err());
    }

    #[test]
    fn acepta_ids_normales() {
        for ok in ["fastfetch", "lib-foo", "tool_2", "a.b"] {
            assert_eq!(id_from_argv0(OsStr::new(ok)).unwrap(), ok);
        }
    }
}
