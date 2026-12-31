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
    /// Carpeta desde la que se invocó (la de la terminal). Solo se conserva con `storage`.
    pub cwd: Option<PathBuf>,
    /// Carpetas reales de sysfs que `hardware-info` abre (ver `discover_hardware`). Vacío si no hay.
    pub hw: Vec<PathBuf>,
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
    /// Carpeta donde arranca el programa: la de datos, o (con `storage`) la desde la que se invocó si está en `~`.
    pub start_dir: PathBuf,
    /// Con `storage`: carpeta personal completa; dentro del sandbox se ocultan los datos de las demás apps.
    pub storage_home: Option<PathBuf>,
    pub network: bool,
    pub env: Vec<(String, String)>,
}

fn p(s: &str) -> PathBuf {
    PathBuf::from(s)
}

/// Lo que `hardware-info` abre siempre: CPU y el modelo que declara el device tree. Archivos concretos, no `/sys`.
const HW_STATIC: [&str; 3] = [
    "/sys/devices/system/cpu",
    "/sys/firmware/devicetree/base/model",
    "/sys/firmware/devicetree/base/compatible",
];

/// Landlock concede por el inodo real, y casi todo lo de `/sys/class/*` y `/sys/bus/*` son enlaces simbólicos
/// hacia `/sys/devices/...`: conceder `/sys/class/drm` no deja leer nada. En vez de abrir `/sys/devices` entero
/// (MAC de las tarjetas de red, números de serie...), se resuelven los enlaces de lo que sí es descriptivo:
/// DMI, pantallas (`drm`), baterías y, de PCI, solo las controladoras de pantalla (clase 0x03xxxx).
/// `sys` es `/sys` (se pasa para poder probar con un árbol falso).
pub fn discover_hardware(sys: &Path) -> Vec<PathBuf> {
    fn add(out: &mut Vec<PathBuf>, base: &Path, p: PathBuf) {
        if let Ok(c) = std::fs::canonicalize(&p)
            && c.starts_with(base)
        {
            out.push(c);
        }
    }
    let mut out: Vec<PathBuf> = vec![];
    let Ok(base) = std::fs::canonicalize(sys) else { return out };
    add(&mut out, &base, sys.join("class/dmi/id"));
    for class in ["class/drm", "class/power_supply"] {
        if let Ok(rd) = std::fs::read_dir(sys.join(class)) {
            for e in rd.flatten() {
                add(&mut out, &base, e.path());
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir(sys.join("bus/pci/devices")) {
        for e in rd.flatten() {
            let is_display = std::fs::read_to_string(e.path().join("class")).map(|c| c.trim().starts_with("0x03")).unwrap_or(false);
            if is_display {
                add(&mut out, &base, e.path());
            }
        }
    }
    // Para listar (`ls /sys/class/drm`, `/sys/bus/pci/devices`) hay que poder leer el directorio mismo; sus
    // entradas son enlaces y no dan acceso a nada más que lo ya resuelto arriba.
    for listing in ["class/drm", "class/power_supply", "bus/pci/devices"] {
        add(&mut out, &base, sys.join(listing));
    }
    out.sort();
    out.dedup();
    let all = out.clone();
    out.retain(|p| !all.iter().any(|q| q != p && p.starts_with(q)));
    out
}

/// Variables del entorno de quien invoca que se dejan pasar. Todo lo demás se descarta
/// (en especial `LD_*`, que cargaría código ajeno dentro del sandbox).
const PASS_VARS: [&str; 9] = ["LANG", "LANGUAGE", "LC_ALL", "TERM", "COLORTERM", "TERM_PROGRAM", "TZ", "USER", "LOGNAME"];

pub fn data_dir(home: &Path, id: &str) -> PathBuf {
    home.join(".var/capps").join(id)
}

pub fn build(spec: &LaunchSpec, root: &Path, host: &Host) -> Policy {
    let data = data_dir(&host.home, &spec.id);
    let mut pol = Policy {
        data_dir: data.clone(),
        start_dir: data.clone(),
        network: spec.permissions.contains(&Permission::Network),
        ..Policy::default()
    };

    // Código del sistema y del propio paquete. `/usr/apps` entero NO se concede: una app no lee a las demás.
    pol.exec_ro.extend(
        [
            "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/bin", "/sbin", "/lib", "/lib64",
        ]
        .map(p),
    );
    // Bibliotecas: solo las que el paquete declara (y las suyas, ver `spec::resolve_libs`), nunca `usr/apps/libs` entero.
    for l in &spec.libs {
        pol.exec_ro.push(root.join("usr/apps/libs").join(l));
    }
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
            Permission::HardwareInfo => {
                pol.ro.extend(HW_STATIC.map(p));
                pol.ro.extend(host.hw.iter().cloned());
            }
            Permission::PackageList => {
                // Solo la carpeta de manifiestos verificados (uno por paquete instalado). Nada más de `/var/lib/sps`.
                pol.ro.push(root.join("var/lib/sps/manifests"));
            }
            Permission::Storage => {
                // Toda la carpeta personal en lectura y escritura. Landlock no sabe excluir una subcarpeta de una
                // concedida, así que los datos de las demás apps (`~/.var/capps/*`) se ocultan en el namespace de
                // montaje al lanzar (ver `run::hide_other_apps`); aquí solo se marca.
                pol.rw.push(host.home.clone());
                pol.storage_home = Some(host.home.clone());
                // El programa arranca donde el usuario lo invocó si eso está dentro de `~` y no es la zona de apps.
                if let Some(cwd) = &host.cwd {
                    if cwd.starts_with(&host.home) && !cwd.starts_with(host.home.join(".var/capps")) {
                        pol.start_dir = cwd.clone();
                    }
                }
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
    // Dominios XDG del paquete: su configuración y datos por omisión viven dentro de su propia carpeta
    // (`etc/xdg`, `share`), que ya es legible. `XDG_CONFIG_HOME` (en la carpeta de datos) sigue mandando.
    let inst = spec.install_dir.to_string_lossy();
    env.insert("XDG_CONFIG_DIRS".into(), format!("{inst}/etc/xdg"));
    env.insert("XDG_DATA_DIRS".into(), format!("{inst}/share:/usr/share"));
    env.insert("TMPDIR".into(), "/tmp".into());
    if !spec.libs.is_empty() {
        // Se limpia `LD_*` del entorno del invocador; este es el único que se fija, y solo con las bibliotecas declaradas.
        let dirs: Vec<String> = spec.libs.iter().map(|l| root.join("usr/apps/libs").join(l).join("lib").to_string_lossy().into_owned()).collect();
        env.insert("LD_LIBRARY_PATH".into(), dirs.join(":"));
    }
    if pol.storage_home.is_some() {
        // HOME sigue siendo la carpeta de datos de la tool (su configuración no se mezcla con la tuya);
        // la real se anuncia aparte para quien la necesite.
        env.insert("COSMIC_USER_HOME".into(), host.home.to_string_lossy().into_owned());
    }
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
        Host { home: "/home/u".into(), vars, cwd: None, hw: vec![] }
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
    fn los_dominios_xdg_apuntan_al_propio_paquete() {
        for (kind, dir) in [("tool", "/usr/apps/tools/demo"), ("app", "/usr/apps/demo")] {
            let pol = build(&spec_with("[]", kind), Path::new("/"), &host());
            let env: BTreeMap<_, _> = pol.env.iter().cloned().collect();
            assert_eq!(env["XDG_CONFIG_DIRS"], format!("{dir}/etc/xdg"));
            assert_eq!(env["XDG_DATA_DIRS"], format!("{dir}/share:/usr/share"));
            // lo que se anuncia ya es legible: la carpeta del paquete se concede entera para leer y ejecutar
            assert!(pol.exec_ro.contains(&PathBuf::from(dir)), "{:?}", pol.exec_ro);
        }
        // lo del anfitrión no se hereda
        let mut h = host();
        h.vars.insert("XDG_CONFIG_DIRS".into(), "/home/u/secreto".into());
        h.vars.insert("XDG_DATA_DIRS".into(), "/home/u/secreto".into());
        let pol = build(&spec_with("[]", "tool"), Path::new("/"), &h);
        assert!(pol.env.iter().all(|(_, v)| !v.contains("secreto")), "{:?}", pol.env);
    }

    #[test]
    fn hardware_info_abre_solo_lectura_y_rutas_concretas() {
        let mut h = host();
        h.hw = vec!["/sys/devices/pci0000:00/0000:00:01.0".into()];
        let pol = build(&spec_with(r#"["hardware-info"]"#, "tool"), Path::new("/"), &h);
        for r in ["/sys/devices/system/cpu", "/sys/firmware/devicetree/base/model", "/sys/devices/pci0000:00/0000:00:01.0"] {
            assert!(pol.ro.contains(&PathBuf::from(r)), "falta {r}");
        }
        for malo in ["/sys", "/sys/devices", "/sys/class", "/sys/class/net", "/sys/bus"] {
            assert!(!pol.ro.contains(&PathBuf::from(malo)) && !pol.rw.contains(&PathBuf::from(malo)), "no debía abrir {malo}");
        }
        assert!(!pol.network && pol.dev.iter().all(|d| !d.starts_with("/dev/dri")), "no implica red ni GPU");
        let sin = build(&spec_with("[]", "tool"), Path::new("/"), &h);
        assert!(sin.ro.iter().all(|r| !r.starts_with("/sys")), "sin el permiso no se ve /sys: {:?}", sin.ro);
    }

    #[test]
    fn package_list_abre_solo_la_carpeta_de_manifiestos_en_lectura() {
        let pol = build(&spec_with(r#"["package-list"]"#, "tool"), Path::new("/"), &host());
        let m = PathBuf::from("/var/lib/sps/manifests");
        assert!(pol.ro.contains(&m), "falta {m:?}: {:?}", pol.ro);
        for malo in ["/var", "/var/lib", "/var/lib/sps", "/var/cache/sps", "/var/lib/sps/sync"] {
            assert!(!pol.ro.contains(&PathBuf::from(malo)) && !pol.rw.contains(&PathBuf::from(malo)), "no debía abrir {malo}");
        }
        assert!(!pol.rw.iter().any(|r| r.starts_with("/var")), "nunca escritura: {:?}", pol.rw);
        assert!(!pol.network, "no implica red");
        let sin = build(&spec_with("[]", "tool"), Path::new("/"), &host());
        assert!(sin.ro.iter().all(|r| !r.starts_with("/var")), "sin el permiso no se ve /var: {:?}", sin.ro);
        let raiz = build(&spec_with(r#"["package-list"]"#, "tool"), Path::new("/mnt/img"), &host());
        assert!(raiz.ro.contains(&PathBuf::from("/mnt/img/var/lib/sps/manifests")), "respeta --root: {:?}", raiz.ro);
    }

    #[test]
    fn storage_abre_la_carpeta_personal_y_arranca_donde_se_invoco() {
        let mut h = host();
        h.cwd = Some("/home/u/Dev/proyecto".into());
        let pol = build(&spec_with(r#"["storage"]"#, "tool"), Path::new("/"), &h);
        assert!(has(&pol.rw, "/home/u"), "{:?}", pol.rw);
        assert_eq!(pol.storage_home.as_deref(), Some(Path::new("/home/u")));
        assert_eq!(pol.start_dir, Path::new("/home/u/Dev/proyecto"));
        let env: BTreeMap<_, _> = pol.env.iter().cloned().collect();
        assert_eq!(env["COSMIC_USER_HOME"], "/home/u");
        assert_eq!(env["HOME"], "/home/u/.var/capps/demo", "HOME sigue siendo la carpeta de datos de la tool");
        assert!(!pol.network, "no implica red");
        // fuera de ~, en la zona de apps o en una carpeta hermana: arranca en su carpeta de datos
        for cwd in ["/usr/share", "/home/u/.var/capps/otra", "/home/ux", "/"] {
            let mut h = host();
            h.cwd = Some(cwd.into());
            let pol = build(&spec_with(r#"["storage"]"#, "tool"), Path::new("/"), &h);
            assert_eq!(pol.start_dir, pol.data_dir, "cwd {cwd}");
        }
        // sin el permiso no se abre ~ ni se conserva el directorio de invocación
        let sin = build(&spec_with("[]", "tool"), Path::new("/"), &h);
        assert!(!has(&sin.rw, "/home/u") && sin.storage_home.is_none());
        assert_eq!(sin.start_dir, sin.data_dir);
        assert!(!sin.env.iter().any(|(k, _)| k == "COSMIC_USER_HOME"));
    }

    #[test]
    fn descubre_pantallas_baterias_y_solo_gpus_de_pci() {
        use std::os::unix::fs::symlink;
        let sys = std::env::temp_dir().join(format!("clauncher-sysfs-{}", std::process::id()));
        let w = |p: &str, c: &str| {
            let f = sys.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, c).unwrap();
        };
        w("devices/pci0000:00/0000:00:01.0/class", "0x030000\n"); // GPU
        w("devices/pci0000:00/0000:00:02.0/class", "0x020000\n"); // tarjeta de red: NO
        w("devices/pci0000:00/0000:00:02.0/net/eth0/address", "52:54:00:12:34:56\n");
        w("devices/pci0000:00/0000:00:01.0/virtio0/drm/card0/dev", "226:0\n");
        w("devices/pci0000:00/0000:00:01.0/virtio0/drm/card0/card0-Virtual-1/modes", "1024x768\n");
        w("devices/LNXSYSTM:00/BAT0/capacity", "80\n");
        w("devices/virtual/dmi/id/product_name", "demo\n");
        for d in ["class/drm", "class/power_supply", "class/dmi", "bus/pci/devices"] {
            std::fs::create_dir_all(sys.join(d)).unwrap();
        }
        symlink("../../devices/pci0000:00/0000:00:01.0/virtio0/drm/card0", sys.join("class/drm/card0")).unwrap();
        symlink("../../devices/pci0000:00/0000:00:01.0/virtio0/drm/card0/card0-Virtual-1", sys.join("class/drm/card0-Virtual-1")).unwrap();
        symlink("../../devices/LNXSYSTM:00/BAT0", sys.join("class/power_supply/BAT0")).unwrap();
        symlink("../../devices/virtual/dmi/id", sys.join("class/dmi/id")).unwrap();
        symlink("../../../devices/pci0000:00/0000:00:01.0", sys.join("bus/pci/devices/0000:00:01.0")).unwrap();
        symlink("../../../devices/pci0000:00/0000:00:02.0", sys.join("bus/pci/devices/0000:00:02.0")).unwrap();
        // un enlace que escapa de /sys no se sigue
        symlink("/etc", sys.join("class/power_supply/FUERA")).unwrap();

        let base = std::fs::canonicalize(&sys).unwrap();
        let hw = discover_hardware(&sys);
        let has = |rel: &str| hw.contains(&base.join(rel));
        assert!(has("devices/pci0000:00/0000:00:01.0"), "{hw:?}");
        assert!(has("devices/LNXSYSTM:00/BAT0") && has("devices/virtual/dmi/id"), "{hw:?}");
        assert!(!has("devices/pci0000:00/0000:00:02.0"), "la tarjeta de red (MAC) no debe abrirse: {hw:?}");
        assert!(has("class/drm") && has("bus/pci/devices") && has("class/power_supply"), "los directorios para listar: {hw:?}");
        assert!(!has("class/net") && !has("bus"), "no se abre más de lo necesario: {hw:?}");
        assert!(hw.iter().all(|p| p.starts_with(&base)), "nada fuera de sysfs: {hw:?}");
        assert!(!hw.iter().any(|p| p.starts_with(base.join("devices/pci0000:00/0000:00:01.0/virtio0")) && p != &base.join("devices/pci0000:00/0000:00:01.0")), "lo anidado ya está cubierto: {hw:?}");
        let _ = std::fs::remove_dir_all(&sys);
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

    #[test]
    fn solo_se_exponen_las_bibliotecas_declaradas_y_ld_library_path_sale_de_ellas() {
        let j = r#"{"format":1,"id":"demo","package_kind":"tool","version":"1","arch":"arm64","dependencies":["liba>=1.0","libb"],"files":[]}"#;
        let sp = spec::parse(Path::new("/"), "demo", j).unwrap();
        let pol = build(&sp, Path::new("/"), &host());
        assert!(has(&pol.exec_ro, "/usr/apps/libs/liba") && has(&pol.exec_ro, "/usr/apps/libs/libb"), "{:?}", pol.exec_ro);
        assert!(!has(&pol.exec_ro, "/usr/apps/libs"), "no se concede `usr/apps/libs` entero: {:?}", pol.exec_ro);
        let env: BTreeMap<_, _> = pol.env.iter().cloned().collect();
        assert_eq!(env["LD_LIBRARY_PATH"], "/usr/apps/libs/liba/lib:/usr/apps/libs/libb/lib", "el del invocador (/tmp) no cuenta");
        // sin dependencias: ni carpeta de bibliotecas ni LD_LIBRARY_PATH
        let sin = build(&spec_with("[]", "tool"), Path::new("/"), &host());
        assert!(!sin.exec_ro.iter().any(|x| x.starts_with("/usr/apps/libs")), "{:?}", sin.exec_ro);
        assert!(!sin.env.iter().any(|(k, _)| k == "LD_LIBRARY_PATH"));
    }
}
