//! clauncher — lanzador con sandbox de CosmicOS.

use clauncher::run::{self, Options};
use std::ffi::OsString;
use std::path::PathBuf;

const USO: &str = "\
clauncher — lanza una app o tool instalada con SPS dentro de su sandbox

uso:
  clauncher run [opciones] <id> [-- argumentos...]
  clauncher explain [opciones] <id>      muestra la política sin aplicarla
  clauncher doctor                       comprueba qué ofrece el kernel

opciones:
  --root DIR      raíz del almacén de SPS (por omisión /)
  --home DIR      carpeta personal (por omisión $HOME)
  --allow-root    permite ejecutar como root (solo para pruebas)
";

fn fail(msg: &str) -> ! {
    eprintln!("clauncher: error: {msg}");
    std::process::exit(125)
}

fn main() {
    let mut it = std::env::args_os().skip(1);
    let Some(cmd) = it.next() else {
        eprint!("{USO}");
        std::process::exit(2)
    };
    match cmd.to_str() {
        Some("doctor") => {
            let checks = run::doctor();
            let mut bad = false;
            for c in &checks {
                println!("{} {:<30} {}", if c.ok { "ok " } else { "FALTA" }, c.name, c.detail);
                bad |= !c.ok;
            }
            std::process::exit(if bad { 1 } else { 0 })
        }
        Some("run") | Some("explain") => {
            let explain = cmd == "explain";
            let mut opts = Options::default();
            let mut id: Option<String> = None;
            while let Some(a) = it.next() {
                match a.to_str() {
                    Some("--root") => opts.root = PathBuf::from(it.next().unwrap_or_else(|| fail("--root necesita un valor"))),
                    Some("--home") => opts.home = Some(PathBuf::from(it.next().unwrap_or_else(|| fail("--home necesita un valor")))),
                    Some("--allow-root") => opts.allow_root = true,
                    Some("--") => {
                        opts.args = it.by_ref().collect::<Vec<OsString>>();
                        break;
                    }
                    Some(s) if s.starts_with("--") => fail(&format!("opción desconocida: {s}")),
                    Some(s) if id.is_none() => id = Some(s.to_string()),
                    _ => fail("argumento inesperado (los argumentos de la app van después de `--`)"),
                }
            }
            let Some(id) = id else { fail("falta el id de la app") };
            if explain {
                match run::explain(&id, &opts) {
                    Ok(t) => print!("{t}"),
                    Err(e) => fail(&e.0),
                }
            } else {
                match run::run(&id, &opts) {
                    Ok(code) => std::process::exit(code),
                    Err(e) => fail(&e.0),
                }
            }
        }
        Some("-h") | Some("--help") | Some("help") => print!("{USO}"),
        _ => {
            eprint!("{USO}");
            std::process::exit(2)
        }
    }
}
