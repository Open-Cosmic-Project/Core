//! Política de aislamiento: función pura de (spec, entorno) → qué se puede leer, escribir y ejecutar.
//! No toca el sistema: `clauncher explain <id>` la imprime y `run` la aplica.

use crate::spec::{Kind, LaunchSpec, Permission};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Foto del entorno de quien invoca (se pasa explícita para poder probar sin tocar el proceso).
#[derive(Debug, Clone, Default)]
pub struct Host {
    pub home: PathBuf,
    pub vars: BTreeMap<String, String>,
}

impl Host {
    fn xdg_runtime(&self) -> Option<PathBuf> {
        self.vars.get("XDG_RUNTIME_DIR").filter(|s| s.starts_with('/')).map(PathBuf::from)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Lectura y ejecución (código y bibliotecas).
    pub exec_ro: Vec<PathBuf>,
    /// Solo lectura.
    pub ro: Vec<PathBuf>,
    /// Lectura y escritura completas.
    pub rw: Vec<PathBuf>,
    /// Dispositivos: lectura, escritura e ioctl.
    pub dev: Vec<PathBuf>,
    pub data_dir: PathBuf,
    pub network: bool,
    pub env: Vec<(String, String)>,
}

fn p(s: &str) -> PathBuf {
    PathBuf::from(s)
}

/// Variables del entorno de quien invoca que se dejan pasar. Todo lo demás se descarta
/// (en especial `LD_*`, que cargaría código ajeno dentro del sandbox).
const PASS_VARS: [&str; 9] = ["LANG", "LANGUAGE", "LC_ALL", "TERM", "COLORTERM", "TERM_PROGRAM", "TZ", "USER", "LOGNAME"];

pub fn data_dir(home: &Path, id: &str) -> PathBuf {
    home.join(".var/capps").join(id)
}

pub fn build(spec: &LaunchSpec, root: &Path, host: &Host) -> Policy {
    let data = data_dir(&host.home, &spec.id);
    let mut pol = Policy { data_dir: data.clone(), network: spec.permissions.contains(&Permission::Network), ..Policy::default() };

    // Código del sistema y del propio paquete. `/usr/apps` entero NO se concede: una app no lee a las demás.
    pol.exec_ro.extend(
        [
            "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/bin", "/sbin", "/lib", "/lib64",
        ]
        .map(p),
    );
    pol.exec_ro.push(root.join("usr/apps/libs"));
    pol.exec_ro.push(spec.install_dir.clone());

    // Datos compartidos y configuración mínima.
    pol.ro.push(p("/usr/share"));
    pol.ro.push(p("/proc")); // dentro del namespace de PID solo se ven los procesos de la propia app
    pol.ro.extend(
        [
            "/etc/ld.so.cache", "/etc/localtime", "/etc/os-release", "/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
            "/etc/ssl", "/etc/ca-certificates", "/etc/pki", "/etc/fonts", "/etc/xkb", "/etc/locale.alias",
        ]
        .map(p),
    );

    // Solo escritura propia: su carpeta de datos y un /tmp privado.
    pol.rw.push(data.clone());
    pol.rw.push(p("/tmp"));

    pol.dev.extend(["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"].map(p));

    let xdg = host.xdg_runtime();
    let mut forward_display = false;

    for perm in &spec.permissions {
        match perm {
            Permission::Network => {
                pol.ro.extend(["/etc/resolv.conf", "/etc/hosts", "/etc/services", "/etc/protocols"].map(p));
            }
            Permission::Display => {
                if let Some(x) = &xdg {
                    let name = host.vars.get("WAYLAND_DISPLAY").filter(|n| !n.is_empty() && !n.contains('/')).cloned();
                    pol.rw.push(x.join(name.unwrap_or_else(|| "wayland-0".into())));
                    forward_display = true;
                }
            }
            Permission::Gpu => {
                pol.dev.push(p("/dev/dri"));
                pol.ro.extend(["/sys/dev/char", "/sys/devices", "/sys/class/drm", "/etc/vulkan", "/etc/glvnd", "/etc/OpenCL"].map(p));
            }
            Permission::Audio => {
                if let Some(x) = &xdg {
                    pol.rw.push(x.join("pipewire-0"));
                    pol.rw.push(x.join("pulse"));
                    forward_display = true;
                }
            }
        }
    }

    // Entorno: lista blanca + el propio de la app.
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &host.vars {
        if PASS_VARS.contains(&k.as_str()) || k.starts_with("LC_") {
            env.insert(k.clone(), v.clone());
        }
    }
    let d = data.to_string_lossy().into_owned();
    env.insert("PATH".into(), "/usr/apps/bin:/usr/bin".into());
    env.insert("HOME".into(), d.clone());
    env.insert("XDG_CONFIG_HOME".into(), format!("{d}/.config"));
    env.insert("XDG_CACHE_HOME".into(), format!("{d}/.cache"));
    env.insert("XDG_DATA_HOME".into(), format!("{d}/.local/share"));
    env.insert("XDG_STATE_HOME".into(), format!("{d}/.local/state"));
    env.insert("TMPDIR".into(), "/tmp".into());
    env.insert("COSMIC_APP_ID".into(), spec.id.clone());
    env.insert("COSMIC_APP_CLASS".into(), spec.class.clone());
    env.insert("COSMIC_APP_KIND".into(), if spec.kind == Kind::App { "app" } else { "tool" }.into());
    if forward_display {
        if let Some(x) = &xdg {
            env.insert("XDG_RUNTIME_DIR".into(), x.to_string_lossy().into_owned());
        }
        if spec.permissions.contains(&Permission::Display) {
            if let Some(w) = host.vars.get("WAYLAND_DISPLAY").filter(|n| !n.is_empty() && !n.contains('/')) {
                env.insert("WAYLAND_DISPLAY".into(), w.clone());
            } else {
                env.insert("WAYLAND_DISPLAY".into(), "wayland-0".into());
            }
        }
    }
    pol.env = env.into_iter().collect();
    pol
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec;

    fn spec_with(perms: &str, kind: &str) -> LaunchSpec {
        let j = format!(
            r#"{{"format":1,"id":"demo","package_kind":"{kind}","version":"1","arch":"arm64","meta":{{"declared_permissions":{perms}}},"files":[]}}"#
        );
        spec::parse(Path::new("/"), "demo", &j).unwrap()
    }

    fn host() -> Host {
        let mut vars = BTreeMap::new();
        for (k, v) in [
            ("LANG", "es_CO.UTF-8"), ("LD_PRELOAD", "/tmp/evil.so"), ("LD_LIBRARY_PATH", "/tmp"), ("SECRET_TOKEN", "x"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"), ("WAYLAND_DISPLAY", "wayland-1"), ("LC_TIME", "C"), ("PATH", "/home/u/bin"),
        ] {
            vars.insert(k.into(), v.into());
        }
        Host { home: "/home/u".into(), vars }
    }

    fn has(v: &[PathBuf], s: &str) -> bool {
        v.iter().any(|x| x == Path::new(s))
    }

    #[test]
    fn sin_permisos_no_hay_red_ni_pantalla_ni_gpu() {
        let pol = build(&spec_with("[]", "app"), Path::new("/"), &host());
        assert!(!pol.network);
        assert!(!has(&pol.dev, "/dev/dri"));
        assert!(!pol.rw.iter().any(|x| x.starts_with("/run/user")));
        assert!(!has(&pol.ro, "/etc/resolv.conf"));
        assert_eq!(pol.data_dir, Path::new("/home/u/.var/capps/demo"));
        assert!(has(&pol.rw, "/home/u/.var/capps/demo") && has(&pol.rw, "/tmp"));
    }

    #[test]
    fn no_se_concede_usr_apps_entero() {
        let pol = build(&spec_with("[]", "app"), Path::new("/"), &host());
        for l in [&pol.exec_ro, &pol.ro, &pol.rw] {
            assert!(!has(l, "/usr/apps") && !has(l, "/usr") && !has(l, "/"), "{l:?}");
        }
        assert!(has(&pol.exec_ro, "/usr/apps/demo"));
    }

    #[test]
    fn cada_permiso_abre_solo_lo_suyo() {
        let pol = build(&spec_with(r#"["network","display","gpu","audio"]"#, "app"), Path::new("/"), &host());
        assert!(pol.network && has(&pol.ro, "/etc/resolv.conf"));
        assert!(has(&pol.rw, "/run/user/1000/wayland-1"));
        assert!(has(&pol.dev, "/dev/dri") && has(&pol.ro, "/sys/dev/char"));
        assert!(has(&pol.rw, "/run/user/1000/pipewire-0"));
    }

    #[test]
    fn entorno_limpio() {
        let pol = build(&spec_with(r#"["display"]"#, "tool"), Path::new("/"), &host());
        let env: BTreeMap<_, _> = pol.env.iter().cloned().collect();
        assert!(!env.contains_key("LD_PRELOAD") && !env.contains_key("LD_LIBRARY_PATH") && !env.contains_key("SECRET_TOKEN"));
        assert_eq!(env["LANG"], "es_CO.UTF-8");
        assert_eq!(env["LC_TIME"], "C");
        assert_eq!(env["HOME"], "/home/u/.var/capps/demo");
        assert_eq!(env["PATH"], "/usr/apps/bin:/usr/bin");
        assert_eq!(env["WAYLAND_DISPLAY"], "wayland-1");
        assert_eq!(env["COSMIC_APP_KIND"], "tool");
    }

    #[test]
    fn sin_display_no_se_pasa_el_socket_del_compositor() {
        let pol = build(&spec_with("[]", "app"), Path::new("/"), &host());
        let env: BTreeMap<_, _> = pol.env.iter().cloned().collect();
        assert!(!env.contains_key("WAYLAND_DISPLAY") && !env.contains_key("XDG_RUNTIME_DIR"));
    }

    #[test]
    fn wayland_display_con_barras_se_ignora() {
        let mut h = host();
        h.vars.insert("WAYLAND_DISPLAY".into(), "../../etc/shadow".into());
        let pol = build(&spec_with(r#"["display"]"#, "app"), Path::new("/"), &h);
        assert!(has(&pol.rw, "/run/user/1000/wayland-0"));
        assert!(!pol.rw.iter().any(|x| x.to_string_lossy().contains("..")));
    }
}
