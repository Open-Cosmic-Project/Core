//! Unidades de servicio: archivos TOML en `/etc/cinit.d/*.toml`.
//!
//! Una unidad mala NUNCA detiene el arranque: se descarta y se informa.
//! Reglas de confianza (igual que `sudo.conf`): el archivo debe ser un
//! archivo regular (no enlace simbólico), del dueño esperado (root en el
//! sistema) y no escribible por grupo ni otros.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Restart {
    /// Se lanza una vez. Si sale bien, queda "hecho"; si falla, "fallido".
    #[default]
    No,
    OnFailure,
    Always,
}

fn d_delay() -> u64 {
    500
}
fn d_ready() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// argv completo; `exec[0]` es ruta absoluta.
    pub exec: Vec<String>,
    /// Unidades que deben estar listas antes de lanzar esta.
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default)]
    pub restart: Restart,
    /// Espera base antes de reiniciar (se duplica en cada reinicio seguido, tope 30 s).
    #[serde(default = "d_delay")]
    pub restart_delay_ms: u64,
    /// Cuándo cuenta la unidad como "lista" para sus dependientes:
    /// - con `ready_socket`: cuando ese socket Unix aparece (plazo `ready_timeout_ms`);
    /// - sin él y con `restart = "no"` (un solo disparo): cuando termina con código 0;
    /// - sin él y con reinicio: en cuanto se lanza.
    #[serde(default)]
    pub ready_socket: Option<PathBuf>,
    #[serde(default = "d_ready")]
    pub ready_timeout_ms: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        && !n.starts_with('.')
}

pub fn validate(u: &Unit) -> Result<(), String> {
    if !valid_name(&u.name) {
        return Err(format!("nombre no válido: {:?}", u.name));
    }
    if u.exec.is_empty() || !u.exec[0].starts_with('/') {
        return Err("`exec` debe empezar por una ruta absoluta".into());
    }
    if u.exec.iter().any(|a| a.contains('\0')) {
        return Err("`exec` contiene un byte nulo".into());
    }
    if u.after.iter().any(|a| a == &u.name) {
        return Err("depende de sí misma".into());
    }
    if let Some(p) = &u.ready_socket
        && !p.is_absolute()
    {
        return Err("`ready_socket` debe ser absoluta".into());
    }
    if u.env.keys().any(|k| k.is_empty() || k.contains('=') || k.contains('\0')) || u.env.values().any(|v| v.contains('\0')) {
        return Err("`env` no válido".into());
    }
    if u.restart_delay_ms == 0 || u.restart_delay_ms > 600_000 || u.ready_timeout_ms == 0 || u.ready_timeout_ms > 600_000 {
        return Err("tiempos fuera de rango (1 ms – 600 s)".into());
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct Loaded {
    /// En orden topológico (las dependencias van antes).
    pub units: Vec<Unit>,
    /// Qué se descartó y por qué.
    pub problems: Vec<String>,
}

fn read_unit(path: &Path, owner: Option<u32>) -> Result<Unit, String> {
    let md = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !md.file_type().is_file() {
        return Err("no es un archivo regular".into());
    }
    let want = owner.unwrap_or_else(|| unsafe { libc::geteuid() });
    if md.uid() != want {
        return Err(format!("dueño uid {} (se esperaba {want})", md.uid()));
    }
    if md.mode() & 0o022 != 0 {
        return Err(format!("permisos {:o}: no debe ser escribible por grupo/otros", md.mode() & 0o7777));
    }
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let u: Unit = toml::from_str(&text).map_err(|e| e.to_string())?;
    validate(&u)?;
    Ok(u)
}

/// Carga `dir/*.toml`. `owner`: uid esperado (`Some(0)` en el sistema).
pub fn load_dir(dir: &Path, owner: Option<u32>) -> Loaded {
    let mut out = Loaded::default();
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            out.problems.push(format!("{}: {e}", dir.display()));
            return out;
        }
    };
    let mut files: Vec<PathBuf> =
        rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "toml")).collect();
    files.sort();

    let mut by_name: BTreeMap<String, Unit> = BTreeMap::new();
    for f in files {
        match read_unit(&f, owner) {
            Ok(u) => {
                if by_name.contains_key(&u.name) {
                    out.problems.push(format!("{}: el nombre {} ya existe", f.display(), u.name));
                } else {
                    by_name.insert(u.name.clone(), u);
                }
            }
            Err(e) => out.problems.push(format!("{}: {e}", f.display())),
        }
    }

    // Dependencias desconocidas: se descartan en cascada.
    loop {
        let names: BTreeSet<String> = by_name.keys().cloned().collect();
        let bad: Vec<(String, String)> = by_name
            .values()
            .filter_map(|u| u.after.iter().find(|a| !names.contains(*a)).map(|a| (u.name.clone(), a.clone())))
            .collect();
        if bad.is_empty() {
            break;
        }
        for (n, dep) in bad {
            by_name.remove(&n);
            out.problems.push(format!("{n}: depende de {dep}, que no existe o fue descartada"));
        }
    }

    // Orden topológico (Kahn). Lo que sobre está en un ciclo (o depende de uno).
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut remaining: Vec<String> = by_name.keys().cloned().collect();
    loop {
        let (ready, rest): (Vec<String>, Vec<String>) =
            remaining.into_iter().partition(|n| by_name[n].after.iter().all(|a| done.contains(a)));
        if ready.is_empty() {
            for n in rest {
                out.problems.push(format!("{n}: ciclo de dependencias"));
            }
            break;
        }
        for n in &ready {
            done.insert(n.clone());
            out.units.push(by_name[n].clone());
        }
        remaining = rest;
        if remaining.is_empty() {
            break;
        }
    }
    out
}
