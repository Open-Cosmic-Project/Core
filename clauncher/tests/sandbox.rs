//! Pruebas reales: lanzan apps falsas con el binario `clauncher` y miran qué ven desde dentro.
//! Se saltan (con aviso) si este kernel o este usuario no puede crear los namespaces.
//!
//! Las carpetas de prueba viven en `CLAUNCHER_TEST_DIR` o, si no existe, en `target/tmp`; nunca en /tmp
//! (dentro del sandbox /tmp es un tmpfs privado y taparía el paquete).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_clauncher");

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn can_sandbox() -> bool {
    Command::new(BIN).arg("doctor").output().map(|o| o.status.success()).unwrap_or(false)
}

macro_rules! need_sandbox {
    () => {
        if !can_sandbox() {
            eprintln!("SALTADA: este kernel o usuario no puede crear los namespaces (clauncher doctor)");
            return;
        }
    };
}

struct Fx {
    base: PathBuf,
}

impl Fx {
    fn new(name: &str) -> Fx {
        let top = std::env::var_os("CLAUNCHER_TEST_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
        let base = top.join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in ["root/var/lib/sps/manifests", "home", "outside"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        std::fs::write(base.join("outside/secret.txt"), "SECRETO").unwrap();
        Fx { base }
    }

    fn root(&self) -> PathBuf {
        self.base.join("root")
    }
    fn home(&self) -> PathBuf {
        self.base.join("home")
    }
    fn outside(&self) -> PathBuf {
        self.base.join("outside")
    }

    /// Instala un paquete falso: manifiesto + ejecutable.
    fn install(&self, id: &str, kind: &str, meta: &str, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let sub = if kind == "tool" { format!("usr/apps/tools/{id}") } else { format!("usr/apps/{id}") };
        let dir = self.root().join(&sub);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let exe = dir.join("bin").join(id);
        std::fs::write(&exe, script).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let m = format!(r#"{{"format":1,"id":"{id}","package_kind":"{kind}","version":"1.0","arch":"arm64","meta":{{{meta}}},"files":[]}}"#);
        std::fs::write(self.root().join(format!("var/lib/sps/manifests/{id}.json")), m).unwrap();
        exe
    }

    fn cmd(&self, id: &str) -> Command {
        let mut c = Command::new(BIN);
        c.arg("run").arg("--root").arg(self.root()).arg("--home").arg(self.home());
        if is_root() {
            c.arg("--allow-root");
        }
        c.arg(id);
        c
    }

    fn run(&self, id: &str) -> Output {
        self.cmd(id).env("SECRET_TOKEN", "abc").env("LD_PRELOAD", "").output().unwrap()
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn kv(o: &Output) -> BTreeMap<String, String> {
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn probe_script(fx: &Fx) -> String {
    let out = fx.outside();
    let other = fx.root().join("usr/apps/otra/bin/otra");
    format!(
        r#"#!/bin/sh
echo "pid=$$"
echo "nonewprivs=$(grep '^NoNewPrivs' /proc/self/status | tr -dc '0-9')"
echo "capeff=$(grep '^CapEff' /proc/self/status | tr -d '\t' | cut -d: -f2)"
echo "capbnd=$(grep '^CapBnd' /proc/self/status | tr -d '\t' | cut -d: -f2)"
echo "capamb=$(grep '^CapAmb' /proc/self/status | tr -d '\t' | cut -d: -f2)"
echo "netns=$(readlink /proc/self/ns/net)"
echo "home=$HOME"
echo "cwd=$(pwd)"
echo "secret_env=${{SECRET_TOKEN:-unset}}"
echo "ld_preload=${{LD_PRELOAD:-unset}}"
echo "app_id=$COSMIC_APP_ID"
( echo hi > "$HOME/ok.txt" ) 2>/dev/null && echo write_data=yes || echo write_data=no
( echo hi > "{out}/nuevo.txt" ) 2>/dev/null && echo write_outside=yes || echo write_outside=no
( cat "{out}/secret.txt" > /dev/null ) 2>/dev/null && echo read_outside=yes || echo read_outside=no
( cat "{other}" > /dev/null ) 2>/dev/null && echo read_other_app=yes || echo read_other_app=no
( echo hi > /tmp/marcador-clauncher-$$ ) 2>/dev/null && echo write_tmp=yes || echo write_tmp=no
( cat /etc/shadow > /dev/null ) 2>/dev/null && echo read_shadow=yes || echo read_shadow=no
exit 7
"#,
        out = out.display(),
        other = other.display()
    )
}

#[test]
fn aislamiento_basico_de_una_app_sin_permisos() {
    need_sandbox!();
    let fx = Fx::new("basico");
    fx.install("otra", "app", "", "#!/bin/sh\necho otra\n");
    fx.install("demo", "app", r#""app_class":"generic","declared_permissions":[]"#, &probe_script(&fx));
    let o = fx.run("demo");
    let r = kv(&o);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(7), "el código de salida de la app se propaga\n{stderr}");
    assert_eq!(r["pid"], "2", "dentro de su namespace de PID: el init es 1 y la app 2");
    assert_eq!(r["nonewprivs"], "1");
    for c in ["capeff", "capbnd", "capamb"] {
        assert_eq!(r[c], "0000000000000000", "{c} debe quedar en cero");
    }
    let host_net = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_ne!(Path::new(&r["netns"]), host_net, "sin permiso de red, namespace de red propio");
    assert_eq!(r["home"], fx.home().join(".var/capps/demo").to_string_lossy());
    assert_eq!(r["cwd"], r["home"]);
    assert_eq!(r["secret_env"], "unset", "las variables ajenas no pasan");
    assert_eq!(r["ld_preload"], "unset");
    assert_eq!(r["app_id"], "demo");
    assert_eq!(r["write_data"], "yes");
    assert_eq!(r["write_tmp"], "yes");
    assert_eq!(r["write_outside"], "no");
    assert_eq!(r["read_outside"], "no");
    assert_eq!(r["read_other_app"], "no", "una app no lee los binarios de las demás");
    assert_eq!(r["read_shadow"], "no");
    // El /tmp de la app es privado: lo que escribe no aparece en el del sistema.
    let leaked = std::fs::read_dir("/tmp").unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("marcador-clauncher-"));
    assert!(!leaked, "el /tmp de la app se filtró al del sistema");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(fx.home().join(".var/capps/demo")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
}

#[test]
fn con_permiso_de_red_comparte_la_red_del_sistema() {
    need_sandbox!();
    let fx = Fx::new("red");
    fx.install("otra", "app", "", "#!/bin/sh\n");
    fx.install("demo", "app", r#""declared_permissions":["network"]"#, &probe_script(&fx));
    let r = kv(&fx.run("demo"));
    let host_net = std::fs::read_link("/proc/self/ns/net").unwrap();
    assert_eq!(Path::new(&r["netns"]), host_net);
    assert_eq!(r["read_outside"], "no", "la red no abre el sistema de archivos");
    assert_eq!(r["capeff"], "0000000000000000");
}

#[test]
fn una_tool_se_lanza_igual_desde_su_carpeta() {
    need_sandbox!();
    let fx = Fx::new("tool");
    fx.install("otra", "app", "", "#!/bin/sh\n");
    fx.install("util", "tool", r#""tool_class":"generic""#, &probe_script(&fx));
    let o = fx.run("util");
    let r = kv(&o);
    assert_eq!(o.status.code(), Some(7), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(r["write_data"], "yes");
    assert_eq!(r["read_outside"], "no");
}

#[test]
fn los_argumentos_llegan_a_la_app() {
    need_sandbox!();
    let fx = Fx::new("args");
    fx.install("demo", "app", "", "#!/bin/sh\necho \"n=$#\"\necho \"a=$1\"\necho \"b=$2\"\n");
    let o = fx.cmd("demo").args(["--", "uno", "dos palabras"]).output().unwrap();
    let r = kv(&o);
    assert_eq!((r["n"].as_str(), r["a"].as_str(), r["b"].as_str()), ("2", "uno", "dos palabras"));
}

#[test]
fn sigterm_llega_a_la_app_y_se_limpia_todo() {
    need_sandbox!();
    let fx = Fx::new("senal");
    fx.install("demo", "app", "", "#!/bin/sh\nsleep 60 &\nwait\n");
    let mut child = fx.cmd("demo").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(800));
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let t0 = std::time::Instant::now();
    let st = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if t0.elapsed().as_secs() > 8 {
            let _ = child.kill();
            panic!("clauncher no terminó tras SIGTERM");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(st.code(), Some(143), "128 + SIGTERM");
}

#[test]
fn errores_claros_antes_de_lanzar() {
    need_sandbox!();
    let fx = Fx::new("errores");
    // Sin manifiesto guardado.
    let o = fx.run("fantasma");
    assert_eq!(o.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&o.stderr).contains("sps -S fantasma"));
    // Bibliotecas: no se ejecutan.
    fx.install("lib1", "library", "", "x");
    let o = fx.run("lib1");
    assert_eq!(o.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&o.stderr).contains("biblioteca"));
    // El ejecutable no puede ser un enlace simbólico.
    let exe = fx.install("enlace", "app", "", "#!/bin/sh\necho hola\n");
    let real = exe.with_file_name("real");
    std::fs::rename(&exe, &real).unwrap();
    std::os::unix::fs::symlink(&real, &exe).unwrap();
    let o = fx.run("enlace");
    assert_eq!(o.status.code(), Some(125));
    // Ejecutable sin permiso de ejecución.
    let exe = fx.install("sinx", "app", "", "#!/bin/sh\n");
    std::fs::set_permissions(&exe, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(fx.run("sinx").status.code(), Some(125));
    // Id con trucos.
    let o = fx.run("../etc");
    assert_eq!(o.status.code(), Some(125));
}

#[test]
fn permisos_no_implementados_o_desconocidos_avisan_y_no_se_conceden() {
    need_sandbox!();
    let fx = Fx::new("avisos");
    fx.install("demo", "app", r#""declared_permissions":["camera","teletransporte"]"#, "#!/bin/sh\necho vivo\n");
    let o = fx.run("demo");
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("\"camera\" aún no está implementado"), "{e}");
    assert!(e.contains("desconocido \"teletransporte\""), "{e}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("vivo"));
}

#[test]
fn como_root_se_niega_salvo_que_se_pida() {
    if !is_root() || !can_sandbox() {
        eprintln!("SALTADA: solo aplica corriendo como root");
        return;
    }
    let fx = Fx::new("root");
    fx.install("demo", "app", "", "#!/bin/sh\necho hola\n");
    let o = Command::new(BIN).arg("run").arg("--root").arg(fx.root()).arg("--home").arg(fx.home()).arg("demo").output().unwrap();
    assert_eq!(o.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&o.stderr).contains("como root"));
}

#[test]
fn explain_no_toca_nada() {
    let fx = Fx::new("explain");
    fx.install("demo", "app", r#""app_class":"browser","declared_permissions":["network","gpu"]"#, "#!/bin/sh\n");
    let o = Command::new(BIN).arg("explain").arg("--root").arg(fx.root()).arg("--home").arg(fx.home()).arg("demo").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(t.contains("clase browser") && t.contains("network, gpu") && t.contains("/dev/dri"), "{t}");
    assert!(!fx.home().join(".var").exists(), "explain no crea la carpeta de datos");
}

#[test]
fn hardware_info_deja_leer_cpu_pero_no_otras_partes_de_sys() {
    need_sandbox!();
    if !Path::new("/sys/devices/system/cpu/online").exists() || !Path::new("/sys/kernel/mm").exists() {
        eprintln!("SALTADA: este equipo no tiene el sysfs esperado");
        return;
    }
    let fx = Fx::new("hwinfo");
    let script = "#!/bin/sh\n( cat /sys/devices/system/cpu/online > /dev/null ) 2>/dev/null && echo cpu=yes || echo cpu=no\n\
( ls /sys/kernel/mm > /dev/null ) 2>/dev/null && echo kernel=yes || echo kernel=no\n\
( ls /sys/class/net > /dev/null ) 2>/dev/null && echo net=yes || echo net=no\n";
    fx.install("con", "tool", r#""tool_class":"generic","declared_permissions":["hardware-info"]"#, script);
    fx.install("sin", "tool", r#""tool_class":"generic""#, script);
    let con = kv(&fx.run("con"));
    assert_eq!(con.get("cpu").map(String::as_str), Some("yes"), "{con:?}");
    assert_eq!(con.get("kernel").map(String::as_str), Some("no"), "hardware-info no abre todo /sys: {con:?}");
    assert_eq!(con.get("net").map(String::as_str), Some("no"), "ni la lista de interfaces de red: {con:?}");
    let sin = kv(&fx.run("sin"));
    assert_eq!(sin.get("cpu").map(String::as_str), Some("no"), "sin el permiso no se lee /sys: {sin:?}");
}

#[test]
fn package_list_deja_leer_manifiestos_pero_no_escribir_ni_ver_el_resto_de_sps() {
    need_sandbox!();
    let fx = Fx::new("pkglist");
    std::fs::create_dir_all(fx.root().join("var/lib/sps/sync")).unwrap();
    std::fs::write(fx.root().join("var/lib/sps/sync/indice"), "x").unwrap();
    let m = fx.root().join("var/lib/sps/manifests");
    let sync = fx.root().join("var/lib/sps/sync");
    let script = format!(
        "#!/bin/sh\n\
echo \"cuenta=$(ls {m} 2>/dev/null | wc -l | tr -dc '0-9')\"\n\
( cat {m}/otra.json > /dev/null ) 2>/dev/null && echo lee=yes || echo lee=no\n\
( echo x > {m}/nuevo.json ) 2>/dev/null && echo escribe=yes || echo escribe=no\n\
( rm {m}/otra.json ) 2>/dev/null && echo borra=yes || echo borra=no\n\
( ls {s} > /dev/null ) 2>/dev/null && echo sync=yes || echo sync=no\n",
        m = m.display(),
        s = sync.display()
    );
    fx.install("otra", "tool", r#""tool_class":"generic""#, "#!/bin/sh\n");
    fx.install("con", "tool", r#""tool_class":"generic","declared_permissions":["package-list"]"#, &script);
    fx.install("sin", "tool", r#""tool_class":"generic""#, &script);
    let con = kv(&fx.run("con"));
    assert_eq!(con.get("cuenta").map(String::as_str), Some("3"), "ve los manifiestos instalados: {con:?}");
    assert_eq!(con.get("lee").map(String::as_str), Some("yes"), "{con:?}");
    assert_eq!(con.get("escribe").map(String::as_str), Some("no"), "solo lectura: {con:?}");
    assert_eq!(con.get("borra").map(String::as_str), Some("no"), "no puede borrar manifiestos: {con:?}");
    assert_eq!(con.get("sync").map(String::as_str), Some("no"), "el resto de /var/lib/sps sigue cerrado: {con:?}");
    assert!(m.join("otra.json").exists() && !m.join("nuevo.json").exists());
    let sin = kv(&fx.run("sin"));
    assert_eq!(sin.get("lee").map(String::as_str), Some("no"), "sin el permiso no se leen: {sin:?}");
    assert_eq!(sin.get("cuenta").map(String::as_str), Some("0"), "{sin:?}");
}

#[test]
fn la_configuracion_por_omision_se_encuentra_dentro_del_paquete() {
    need_sandbox!();
    let fx = Fx::new("xdgdirs");
    let script = "#!/bin/sh\n\
echo \"cfg=$XDG_CONFIG_DIRS\"\n\
echo \"leido=$(cat $XDG_CONFIG_DIRS/demo/config.txt 2>/dev/null)\"\n\
echo \"dato=$(cat ${XDG_DATA_DIRS%%:*}/demo/logo.txt 2>/dev/null)\"\n\
( echo x > $XDG_CONFIG_DIRS/demo/config.txt ) 2>/dev/null && echo escribe=yes || echo escribe=no\n";
    let exe = fx.install("util", "tool", r#""tool_class":"generic""#, script);
    let dir = exe.parent().unwrap().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(dir.join("etc/xdg/demo")).unwrap();
    std::fs::create_dir_all(dir.join("share/demo")).unwrap();
    std::fs::write(dir.join("etc/xdg/demo/config.txt"), "CONFIG_DEL_PAQUETE").unwrap();
    std::fs::write(dir.join("share/demo/logo.txt"), "DATO_DEL_PAQUETE").unwrap();
    let o = kv(&fx.run("util"));
    assert_eq!(o.get("cfg"), Some(&format!("{}/etc/xdg", dir.display())), "{o:?}");
    assert_eq!(o.get("leido").map(String::as_str), Some("CONFIG_DEL_PAQUETE"), "{o:?}");
    assert_eq!(o.get("dato").map(String::as_str), Some("DATO_DEL_PAQUETE"), "{o:?}");
    assert_eq!(o.get("escribe").map(String::as_str), Some("no"), "el paquete es de solo lectura: {o:?}");
}

#[test]
fn storage_da_la_carpeta_personal_pero_oculta_los_datos_de_las_demas_apps() {
    need_sandbox!();
    let fx = Fx::new("storage");
    let home = fx.home();
    std::fs::create_dir_all(home.join("proyecto")).unwrap();
    std::fs::write(home.join("nota.txt"), "NOTA").unwrap();
    std::fs::create_dir_all(home.join(".var/capps/otra")).unwrap();
    std::fs::write(home.join(".var/capps/otra/secreto"), "SECRETO_OTRA").unwrap();
    let script = "#!/bin/sh\n\
echo \"cwd=$(pwd)\"\n\
echo \"home=$HOME\"\n\
echo \"real=$COSMIC_USER_HOME\"\n\
echo \"nota=$(cat $COSMIC_USER_HOME/nota.txt 2>/dev/null)\"\n\
( echo hola > $COSMIC_USER_HOME/proyecto/nuevo.txt ) 2>/dev/null && echo escribe_home=yes || echo escribe_home=no\n\
echo \"otra=$(cat $COSMIC_USER_HOME/.var/capps/otra/secreto 2>/dev/null)\"\n\
echo \"apps=$(ls $COSMIC_USER_HOME/.var/capps 2>/dev/null | tr '\\n' ,)\"\n\
( echo hi > $HOME/ok.txt ) 2>/dev/null && echo escribe_datos=yes || echo escribe_datos=no\n";
    fx.install("con", "tool", r#""tool_class":"generic","declared_permissions":["storage"]"#, script);
    fx.install("sin", "tool", r#""tool_class":"generic""#, script);

    let o = fx.cmd("con").current_dir(home.join("proyecto")).env("SECRET_TOKEN", "abc").output().unwrap();
    let con = kv(&o);
    assert_eq!(con.get("cwd"), Some(&home.join("proyecto").display().to_string()), "arranca donde se invocó: {con:?}");
    assert_eq!(con.get("nota").map(String::as_str), Some("NOTA"), "lee su ~: {con:?}");
    assert_eq!(con.get("escribe_home").map(String::as_str), Some("yes"), "escribe en su ~: {con:?}");
    assert_eq!(std::fs::read_to_string(home.join("proyecto/nuevo.txt")).unwrap().trim(), "hola", "el archivo existe de verdad fuera del sandbox");
    assert_eq!(con.get("otra").map(String::as_str), Some(""), "NO ve los datos de otra app: {con:?}");
    assert_eq!(con.get("apps").map(String::as_str), Some("con,"), "solo existe su propia carpeta: {con:?}");
    assert_eq!(con.get("escribe_datos").map(String::as_str), Some("yes"), "su carpeta de datos sigue siendo suya: {con:?}");
    assert!(home.join(".var/capps/con/ok.txt").exists(), "y es la real, no una copia");
    assert!(home.join(".var/capps/otra/secreto").exists(), "fuera del sandbox nada se ha tocado");
    assert_eq!(con.get("home"), Some(&home.join(".var/capps/con").display().to_string()), "HOME es su carpeta de datos: {con:?}");

    // sin el permiso: ni ~ ni el directorio de invocación
    let o = fx.cmd("sin").current_dir(home.join("proyecto")).output().unwrap();
    let sin = kv(&o);
    assert_eq!(sin.get("nota").map(String::as_str), Some(""), "{sin:?}");
    assert_eq!(sin.get("escribe_home").map(String::as_str), Some("no"), "{sin:?}");
    assert_eq!(sin.get("cwd"), Some(&home.join(".var/capps/sin").display().to_string()), "arranca en su carpeta de datos: {sin:?}");
}
