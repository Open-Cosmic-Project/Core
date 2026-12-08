use cinitd::units::{load_dir, Restart};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn put(dir: &Path, file: &str, text: &str) {
    let p = dir.join(file);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn orders_by_dependencies() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "a.toml", "name='a'\nexec=['/bin/true']\nafter=['b']\n");
    put(d.path(), "b.toml", "name='b'\nexec=['/bin/true']\nafter=['c']\n");
    put(d.path(), "c.toml", "name='c'\nexec=['/bin/true']\nrestart='always'\n");
    let l = load_dir(d.path(), None);
    assert!(l.problems.is_empty(), "{:?}", l.problems);
    let n: Vec<_> = l.units.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(n, ["c", "b", "a"]);
    assert_eq!(l.units[0].restart, Restart::Always);
}

#[test]
fn bad_units_are_dropped_not_fatal() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "ok.toml", "name='ok'\nexec=['/bin/true']\n");
    put(d.path(), "rel.toml", "name='rel'\nexec=['true']\n"); // ruta relativa
    put(d.path(), "extra.toml", "name='extra'\nexec=['/bin/true']\nsuid=true\n"); // campo desconocido
    put(d.path(), "name.toml", "name='Mal Nombre'\nexec=['/bin/true']\n");
    put(d.path(), "ghost.toml", "name='ghost'\nexec=['/bin/true']\nafter=['nadie']\n");
    put(d.path(), "dupe.toml", "name='ok'\nexec=['/bin/false']\n");
    put(d.path(), "no-toml.txt", "name='x'\nexec=['/bin/true']\n");
    let l = load_dir(d.path(), None);
    let n: Vec<_> = l.units.iter().map(|u| u.name.as_str()).collect();
    assert_eq!(n, ["ok"]);
    assert_eq!(l.problems.len(), 5, "{:?}", l.problems);
}

#[test]
fn cycles_and_dependants_of_cycles_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "x.toml", "name='x'\nexec=['/bin/true']\nafter=['y']\n");
    put(d.path(), "y.toml", "name='y'\nexec=['/bin/true']\nafter=['x']\n");
    put(d.path(), "z.toml", "name='z'\nexec=['/bin/true']\nafter=['x']\n");
    put(d.path(), "w.toml", "name='w'\nexec=['/bin/true']\n");
    let l = load_dir(d.path(), None);
    assert_eq!(l.units.len(), 1);
    assert_eq!(l.units[0].name, "w");
    assert_eq!(l.problems.len(), 3);
}

#[test]
fn self_dependency_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "s.toml", "name='s'\nexec=['/bin/true']\nafter=['s']\n");
    let l = load_dir(d.path(), None);
    assert!(l.units.is_empty());
    assert_eq!(l.problems.len(), 1);
}

#[test]
fn writable_by_others_and_symlinks_are_rejected() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "w.toml", "name='w'\nexec=['/bin/true']\n");
    std::fs::set_permissions(d.path().join("w.toml"), std::fs::Permissions::from_mode(0o666)).unwrap();
    put(d.path(), "real.toml.src", "name='l'\nexec=['/bin/true']\n");
    std::os::unix::fs::symlink(d.path().join("real.toml.src"), d.path().join("l.toml")).unwrap();
    let l = load_dir(d.path(), None);
    assert!(l.units.is_empty(), "{:?}", l.units);
    assert_eq!(l.problems.len(), 2, "{:?}", l.problems);
}

#[test]
fn wrong_owner_is_rejected() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "a.toml", "name='a'\nexec=['/bin/true']\n");
    // dueño esperado distinto del real
    let me = unsafe { libc::geteuid() };
    let l = load_dir(d.path(), Some(me.wrapping_add(1)));
    assert!(l.units.is_empty());
    assert_eq!(l.problems.len(), 1);
}

#[test]
fn missing_dir_is_a_problem_not_a_panic() {
    let l = load_dir(Path::new("/no/existe/cinit.d"), None);
    assert!(l.units.is_empty());
    assert_eq!(l.problems.len(), 1);
}

#[test]
fn rejects_out_of_range_times_and_bad_env() {
    let d = tempfile::tempdir().unwrap();
    put(d.path(), "t.toml", "name='t'\nexec=['/bin/true']\nrestart_delay_ms=0\n");
    put(d.path(), "e.toml", "name='e'\nexec=['/bin/true']\n[env]\n'A=B'='x'\n");
    let l = load_dir(d.path(), None);
    assert!(l.units.is_empty());
    assert_eq!(l.problems.len(), 2);
}
