//! Lo que `clauncher` necesita saber de un paquete instalado: tipo, clase, permisos y ejecutable.
//! Se lee del manifiesto que el motor de SPS verificó y guardó al instalar.

use crate::{Result, bail};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const MANIFEST_FORMAT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    App,
    Tool,
}

/// Permisos que `clauncher` sabe conceder hoy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Permission {
    /// Usa la red del sistema (sin esto, namespace de red vacío y TCP denegado).
    Network,
    /// Habla con el compositor (socket Wayland).
    Display,
    /// Acceso a la GPU (`/dev/dri`).
    Gpu,
    /// Habla con el servidor de audio.
    Audio,
    /// Lee datos descriptivos del hardware (CPU, modelo de la placa, pantallas, GPU, batería). Solo lectura.
    HardwareInfo,
    /// Lee la lista de paquetes instalados (`/var/lib/sps/manifests`). Solo lectura.
    PackageList,
    /// Lee y escribe en la carpeta personal del usuario, salvo los datos de las demás apps (`~/.var/capps/*`).
    Storage,
}

/// Nombres reconocidos pero todavía sin implementar: no se conceden y se avisa.
pub const RESERVED: [&str; 4] = ["camera", "microphone", "bluetooth", "usb"];

impl Permission {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "network" => Some(Self::Network),
            "display" => Some(Self::Display),
            "gpu" => Some(Self::Gpu),
            "audio" => Some(Self::Audio),
            "hardware-info" => Some(Self::HardwareInfo),
            "package-list" => Some(Self::PackageList),
            "storage" => Some(Self::Storage),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Display => "display",
            Self::Gpu => "gpu",
            Self::Audio => "audio",
            Self::HardwareInfo => "hardware-info",
            Self::PackageList => "package-list",
            Self::Storage => "storage",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LaunchSpec {
    pub id: String,
    pub kind: Kind,
    pub version: String,
    /// `app_class` (apps) o `tool_class` (tools); `generic` si no declara ninguna.
    pub class: String,
    pub permissions: BTreeSet<Permission>,
    /// Permisos reservados que aún no se implementan (no concedidos).
    pub pending: Vec<String>,
    /// Permisos que no existen (no concedidos).
    pub unknown: Vec<String>,
    /// Ejecutable, relativo a `install_dir` (por omisión `bin/<id>`).
    pub entry: String,
    pub install_dir: PathBuf,
    /// Bibliotecas (`usr/apps/libs/<id>`) que el paquete declara en `dependencies`. `parse` deja aquí solo las
    /// directas; `load` las reemplaza por el cierre transitivo (dependencias primero) comprobando que estén instaladas.
    pub libs: Vec<String>,
}

#[derive(Deserialize)]
struct Raw {
    format: u32,
    id: String,
    #[serde(default = "default_kind")]
    package_kind: String,
    version: String,
    #[serde(default)]
    meta: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    dependencies: Vec<String>,
}

fn default_kind() -> String {
    "app".into()
}

/// Misma regla que el motor: a-z 0-9 . _ + -, empieza por letra o número, máx. 64.
pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._+-".contains(c))
        && !id.contains("..")
}

pub fn manifest_path(root: &Path, id: &str) -> PathBuf {
    root.join("var/lib/sps/manifests").join(format!("{id}.json"))
}

pub fn load(root: &Path, id: &str) -> Result<LaunchSpec> {
    if !valid_id(id) {
        bail!("id no válido: {id:?}");
    }
    let p = manifest_path(root, id);
    let json = match std::fs::read_to_string(&p) {
        Ok(j) => j,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "{id} no tiene manifiesto guardado ({}): no está instalado o se instaló con un sps anterior; reinstálalo con `sps -S {id}`",
            p.display()
        ),
        Err(e) => bail!("no se pudo leer {}: {e}", p.display()),
    };
    let mut spec = parse(root, id, &json)?;
    spec.libs = resolve_libs(root, id, &spec.libs)?;
    Ok(spec)
}

/// Profundidad máxima del árbol de bibliotecas (el motor ya rechaza ciclos al instalar; esto es defensa en profundidad).
const MAX_LIB_DEPTH: usize = 32;

/// Nombre de cada dependencia (`libx>=1.2` -> `libx`). Las versiones las comprueba el motor al instalar; aquí solo
/// importa QUÉ bibliotecas se exponen.
fn dep_names(list: &[String]) -> Result<Vec<String>> {
    if list.len() > 64 {
        bail!("demasiadas dependencias ({})", list.len());
    }
    let mut out: Vec<String> = Vec::new();
    for d in list {
        let name = d.split(['>', '<', '=']).next().unwrap_or("");
        if !valid_id(name) {
            bail!("dependencia no válida en el manifiesto: {d:?}");
        }
        if !out.iter().any(|o| o == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// Cierre transitivo de las bibliotecas que necesita `id`, dependencias primero y sin repetidos. Falla (en vez de
/// lanzar a medias) si falta una, si no es una biblioteca, si hay un ciclo o si el árbol es absurdamente hondo.
pub fn resolve_libs(root: &Path, id: &str, direct: &[String]) -> Result<Vec<String>> {
    fn visit(root: &Path, by: &str, name: &str, stack: &mut Vec<String>, out: &mut Vec<String>) -> Result<()> {
        if out.iter().any(|o| o == name) {
            return Ok(());
        }
        if stack.iter().any(|s| s == name) {
            bail!("ciclo de bibliotecas: {} -> {name}", stack.join(" -> "));
        }
        if stack.len() >= MAX_LIB_DEPTH {
            bail!("árbol de bibliotecas demasiado hondo ({})", stack.join(" -> "));
        }
        let p = manifest_path(root, name);
        let json = match std::fs::read_to_string(&p) {
            Ok(j) => j,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!("{by} necesita la biblioteca {name}, que no está instalada (reinstala {by} con `sps -S {by}`)")
            }
            Err(e) => bail!("no se pudo leer {}: {e}", p.display()),
        };
        let raw: Raw = serde_json::from_str(&json).map_err(|e| crate::Error(format!("manifiesto de {name} ilegible: {e}")))?;
        if raw.format != MANIFEST_FORMAT || raw.id != name {
            bail!("el manifiesto de {name} no es válido");
        }
        if raw.package_kind != "library" {
            bail!("{by} necesita {name}, pero {name} es de tipo {} y no una biblioteca", raw.package_kind);
        }
        if !root.join("usr/apps/libs").join(name).is_dir() {
            bail!("la biblioteca {name} tiene manifiesto pero no su carpeta: reinstálala");
        }
        stack.push(name.to_string());
        for d in dep_names(&raw.dependencies)? {
            visit(root, name, &d, stack, out)?;
        }
        stack.pop();
        out.push(name.to_string());
        Ok(())
    }
    let mut out = Vec::new();
    for d in direct {
        visit(root, id, d, &mut vec![id.to_string()], &mut out)?;
    }
    Ok(out)
}

pub fn parse(root: &Path, id: &str, json: &str) -> Result<LaunchSpec> {
    let raw: Raw = serde_json::from_str(json).map_err(|e| crate::Error(format!("manifiesto ilegible: {e}")))?;
    if raw.format != MANIFEST_FORMAT {
        bail!("formato de manifiesto {} no soportado (se esperaba {MANIFEST_FORMAT})", raw.format);
    }
    if raw.id != id {
        bail!("el manifiesto dice {:?} pero se pidió {id:?}", raw.id);
    }
    let (kind, class_key, install_dir) = match raw.package_kind.as_str() {
        "app" => (Kind::App, "app_class", root.join("usr/apps").join(id)),
        "tool" => (Kind::Tool, "tool_class", root.join("usr/apps/tools").join(id)),
        "library" => bail!("{id} es una biblioteca: no se ejecuta, la cargan otros programas"),
        other => bail!("tipo de paquete desconocido: {other:?}"),
    };
    let class = match raw.meta.get(class_key) {
        None => "generic".to_string(),
        Some(serde_json::Value::String(s)) if !s.is_empty() => s.clone(),
        Some(_) => bail!("{class_key} debe ser un texto"),
    };

    let mut permissions = BTreeSet::new();
    let mut pending = Vec::new();
    let mut unknown = Vec::new();
    for key in ["declared_permissions", "permissions"] {
        for name in permission_names(raw.meta.get(key))? {
            if let Some(p) = Permission::parse(&name) {
                permissions.insert(p);
            } else if RESERVED.contains(&name.as_str()) {
                if !pending.contains(&name) {
                    pending.push(name);
                }
            } else if !unknown.contains(&name) {
                unknown.push(name);
            }
        }
    }

    let entry = match raw.meta.get("entry") {
        None => format!("bin/{id}"),
        Some(serde_json::Value::String(s)) => {
            let bad = s.is_empty() || s.starts_with('/') || s.split('/').any(|c| c.is_empty() || c == "." || c == "..");
            if bad {
                bail!("entry no válido: {s:?} (debe ser una ruta relativa dentro del paquete)");
            }
            s.clone()
        }
        Some(_) => bail!("entry debe ser un texto"),
    };

    let libs = dep_names(&raw.dependencies)?;
    Ok(LaunchSpec { id: id.to_string(), kind, version: raw.version, class, permissions, pending, unknown, entry, install_dir, libs })
}

/// Acepta una lista JSON de textos o un texto separado por comas o espacios.
fn permission_names(v: Option<&serde_json::Value>) -> Result<Vec<String>> {
    match v {
        None => Ok(vec![]),
        Some(serde_json::Value::String(s)) => {
            Ok(s.split(|c: char| c == ',' || c.is_whitespace()).filter(|x| !x.is_empty()).map(str::to_string).collect())
        }
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .map(|x| match x {
                serde_json::Value::String(s) => Ok(s.clone()),
                _ => Err(crate::Error("los permisos deben ser textos".into())),
            })
            .collect(),
        Some(_) => bail!("los permisos deben ser una lista de textos o un texto separado por comas"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(extra: &str, kind: &str) -> String {
        format!(r#"{{"format":1,"id":"demo","package_kind":"{kind}","version":"1.0","arch":"arm64","meta":{{{extra}}},"files":[]}}"#)
    }

    #[test]
    fn app_con_permisos_en_lista() {
        let s = parse(Path::new("/r"), "demo", &m(r#""app_class":"browser","declared_permissions":["network","gpu","camera","teleport"]"#, "app")).unwrap();
        assert_eq!(s.kind, Kind::App);
        assert_eq!(s.class, "browser");
        assert_eq!(s.permissions.iter().map(|p| p.name()).collect::<Vec<_>>(), ["network", "gpu"]);
        assert_eq!(s.pending, ["camera"]);
        assert_eq!(s.unknown, ["teleport"]);
        assert_eq!(s.install_dir, Path::new("/r/usr/apps/demo"));
        assert_eq!(s.entry, "bin/demo");
    }

    #[test]
    fn tool_con_permisos_en_texto_y_clase_generica() {
        let s = parse(Path::new("/r"), "demo", &m(r#""permissions":"network, audio""#, "tool")).unwrap();
        assert_eq!(s.kind, Kind::Tool);
        assert_eq!(s.class, "generic");
        assert_eq!(s.permissions.len(), 2);
        assert_eq!(s.install_dir, Path::new("/r/usr/apps/tools/demo"));
    }

    #[test]
    fn sin_tipo_se_toma_app() {
        let j = r#"{"format":1,"id":"demo","version":"1","arch":"arm64","files":[]}"#;
        assert_eq!(parse(Path::new("/r"), "demo", j).unwrap().kind, Kind::App);
    }

    #[test]
    fn rechaza_bibliotecas_ids_cruzados_y_formatos() {
        assert!(parse(Path::new("/r"), "demo", &m("", "library")).unwrap_err().0.contains("biblioteca"));
        assert!(parse(Path::new("/r"), "otro", &m("", "app")).is_err());
        let f2 = m("", "app").replace(r#""format":1"#, r#""format":2"#);
        assert!(parse(Path::new("/r"), "demo", &f2).is_err());
        assert!(parse(Path::new("/r"), "demo", "{").is_err());
    }

    #[test]
    fn entry_no_puede_escapar() {
        for bad in ["../x", "/bin/sh", "a//b", "./a", ""] {
            let j = m(&format!(r#""entry":"{bad}""#), "app");
            assert!(parse(Path::new("/r"), "demo", &j).is_err(), "{bad:?}");
        }
        let ok = parse(Path::new("/r"), "demo", &m(r#""entry":"libexec/run""#, "app")).unwrap();
        assert_eq!(ok.entry, "libexec/run");
    }

    #[test]
    fn ids_con_trucos_se_rechazan_antes_de_tocar_disco() {
        for bad in ["", "../etc", "a/b", "A", "-x", "a..b"] {
            assert!(!valid_id(bad), "{bad:?}");
            assert!(load(Path::new("/nada"), bad).is_err());
        }
    }

    #[test]
    fn sin_manifiesto_es_un_error_explicito() {
        let e = load(Path::new("/nada"), "demo").unwrap_err().0;
        assert!(e.contains("sps -S demo"), "{e}");
    }

    #[test]
    fn dependencias_declaradas_quedan_como_nombres_sin_versiones() {
        let j = r#"{"format":1,"id":"demo","package_kind":"app","version":"1","arch":"arm64","dependencies":["liba>=1.2","libb<3","libc","liba"],"files":[]}"#;
        assert_eq!(parse(Path::new("/r"), "demo", j).unwrap().libs, ["liba", "libb", "libc"]);
        for bad in [r#"["../x"]"#, r#"["A"]"#, r#"[">=1"]"#, r#"[""]"#] {
            let j = format!(r#"{{"format":1,"id":"demo","version":"1","arch":"arm64","dependencies":{bad},"files":[]}}"#);
            assert!(parse(Path::new("/r"), "demo", &j).is_err(), "{bad}");
        }
    }
}
