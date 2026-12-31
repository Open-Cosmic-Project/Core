//! Bibliotecas (v1.6): solo se exponen las declaradas en `dependencies` (con sus propias dependencias) y
//! `LD_LIBRARY_PATH` sale de ellas. Las pruebas reales compilan una `.so` de verdad y la cargan dentro del sandbox.
//! Se saltan (con aviso) si no hay namespaces o no hay compilador `cc`.

use clauncher::spec;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_clauncher");

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn can_sandbox() -> bool {
    Command::new(BIN).arg("doctor").output().map(|o| o.status.success()).unwrap_or(false)
}

struct Fx {
    base: PathBuf,
}

impl Fx {
    fn new(name: &str) -> Fx {
        let top = std::env::var_os("CLAUNCHER_TEST_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
        let base = top.join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for d in ["root/var/lib/sps/manifests", "home"] {
            std::fs::create_dir_all(base.join(d)).unwrap();
        }
        Fx { base }
    }
    fn root(&self) -> PathBuf {
        self.base.join("root")
    }
    fn manifest(&self, id: &str, kind: &str, deps: &str) {
        let m = format!(r#"{{"format":1,"id":"{id}","package_kind":"{kind}","version":"1.0","arch":"arm64","dependencies":{deps},"files":[]}}"#);
        std::fs::write(self.root().join(format!("var/lib/sps/manifests/{id}.json")), m).unwrap();
    }
    /// Biblioteca instalada: manifiesto + carpeta `usr/apps/libs/<id>/lib`.
    fn lib(&self, id: &str, deps: &str) -> PathBuf {
        self.manifest(id, "library", deps);
        let d = self.root().join("usr/apps/libs").join(id).join("lib");
        std::fs::create_dir_all(&d).unwrap();
        d
    }
    /// Tool instalada con el ejecutable dado (copia de `exe`).
    fn tool(&self, id: &str, deps: &str, exe: &Path) {
        use std::os::unix::fs::PermissionsExt;
        self.manifest(id, "tool", deps);
        let d = self.root().join("usr/apps/tools").join(id).join("bin");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::copy(exe, d.join(id)).unwrap();
        std::fs::set_permissions(d.join(id), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn run(&self, id: &str) -> Output {
        let mut c = Command::new(BIN);
        c.arg("run").arg("--root").arg(self.root()).arg("--home").arg(self.base.join("home"));
        if is_root() {
            c.arg("--allow-root");
        }
        // El entorno del invocador intenta colar bibliotecas: no debe contar.
        c.arg(id).env("LD_LIBRARY_PATH", self.root().join("usr/apps/libs/libx/lib")).output().unwrap()
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn names(v: Vec<String>) -> Vec<String> {
    v
}

#[test]
fn el_cierre_va_con_las_dependencias_primero_sin_repetidos() {
    let fx = Fx::new("cierre");
    fx.lib("liba", r#"["libb>=1","libc"]"#);
    fx.lib("libb", r#"["libc"]"#);
    fx.lib("libc", "[]");
    let libs = spec::resolve_libs(&fx.root(), "demo", &["liba".into()]).unwrap();
    assert_eq!(names(libs), ["libc", "libb", "liba"]);
    assert!(spec::resolve_libs(&fx.root(), "demo", &[]).unwrap().is_empty());
}

#[test]
fn errores_claros_si_falta_no_es_biblioteca_o_hay_ciclo() {
    let fx = Fx::new("errores");
    fx.lib("liba", r#"["libb"]"#);
    let e = spec::resolve_libs(&fx.root(), "demo", &["liba".into()]).unwrap_err().0;
    assert!(e.contains("libb") && e.contains("no está instalada"), "{e}");

    fx.manifest("unaapp", "app", "[]");
    let e = spec::resolve_libs(&fx.root(), "demo", &["unaapp".into()]).unwrap_err().0;
    assert!(e.contains("no una biblioteca"), "{e}");

    fx.manifest("sincarpeta", "library", "[]");
    let e = spec::resolve_libs(&fx.root(), "demo", &["sincarpeta".into()]).unwrap_err().0;
    assert!(e.contains("no su carpeta"), "{e}");

    fx.lib("ciclo1", r#"["ciclo2"]"#);
    fx.lib("ciclo2", r#"["ciclo1"]"#);
    let e = spec::resolve_libs(&fx.root(), "demo", &["ciclo1".into()]).unwrap_err().0;
    assert!(e.contains("ciclo de bibliotecas") && e.contains("ciclo1 -> ciclo2 -> ciclo1"), "{e}");
}

#[test]
fn load_rechaza_lanzar_si_falta_una_biblioteca() {
    let fx = Fx::new("load");
    fx.manifest("demo", "tool", r#"["libx>=1.0"]"#);
    let e = spec::load(&fx.root(), "demo").unwrap_err().0;
    assert!(e.contains("necesita la biblioteca libx"), "{e}");
}

/// Compila una `.so` con SONAME `libx.so.1` (el archivo se llama como el SONAME: .sps no admite enlaces) y un
/// programa que la usa. Devuelve (carpeta de trabajo, ruta de la `.so`, ruta del programa).
fn build_so_and_prog(fx: &Fx) -> Option<(PathBuf, PathBuf)> {
    let w = fx.base.join("build");
    std::fs::create_dir_all(&w).unwrap();
    std::fs::write(w.join("x.c"), "int valor_de_libx(void) { return 42; }\n").unwrap();
    std::fs::write(w.join("main.c"), "#include <stdio.h>\nint valor_de_libx(void);\nint main(void) { printf(\"valor=%d\\n\", valor_de_libx()); return 0; }\n").unwrap();
    let so = w.join("libx.so.1");
    let ok = |c: &mut Command| c.status().map(|s| s.success()).unwrap_or(false);
    if !ok(Command::new("cc").args(["-shared", "-fPIC", "-Wl,-soname,libx.so.1", "-o"]).arg(&so).arg(w.join("x.c"))) {
        return None;
    }
    let prog = w.join("prog");
    if !ok(Command::new("cc").arg(w.join("main.c")).arg(&so).arg("-o").arg(&prog)) {
        return None;
    }
    Some((so, prog))
}

#[test]
fn una_biblioteca_declarada_se_carga_dentro_del_sandbox_y_una_no_declarada_no() {
    if !can_sandbox() {
        eprintln!("SALTADA: este kernel o usuario no puede crear los namespaces (clauncher doctor)");
        return;
    }
    let fx = Fx::new("so");
    let Some((so, prog)) = build_so_and_prog(&fx) else {
        eprintln!("SALTADA: no hay compilador `cc`");
        return;
    };
    let dir = fx.lib("libx", "[]");
    std::fs::copy(&so, dir.join("libx.so.1")).unwrap();
    fx.tool("usa", r#"["libx>=1.0"]"#, &prog);
    fx.tool("nousa", "[]", &prog);

    let o = fx.run("usa");
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "valor=42", "stderr: {}", String::from_utf8_lossy(&o.stderr));
    assert!(o.status.success());

    // Sin declararla no la ve, aunque el invocador ponga LD_LIBRARY_PATH apuntando a ella.
    let o = fx.run("nousa");
    assert!(!o.status.success(), "no debía arrancar sin su biblioteca");
    assert!(String::from_utf8_lossy(&o.stderr).contains("libx.so.1"), "stderr: {}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn explain_lista_las_bibliotecas_y_no_toca_nada() {
    let fx = Fx::new("explain");
    fx.lib("libx", "[]");
    fx.manifest("demo", "tool", r#"["libx"]"#);
    let o = Command::new(BIN).arg("explain").arg("--root").arg(fx.root()).arg("--home").arg(fx.base.join("home")).arg("demo").output().unwrap();
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("bibliotecas: libx"), "{t}");
    assert!(t.contains("usr/apps/libs/libx") && !t.contains("usr/apps/libs\n"), "{t}");
}
