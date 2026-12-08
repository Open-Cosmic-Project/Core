//! Solo para pruebas: el supervisor real (signalfd + recolección de huérfanos) sin el resto de PID 1.
use cinitd::{supervisor::{Config, Supervisor}, units};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let l = units::load_dir(std::path::Path::new(&a[1]), None);
    for p in &l.problems { eprintln!("descartada: {p}"); }
    let cfg = Config { log_dir: a[2].clone().into(), reap_all: true, path_env: "/usr/bin:/bin".into() };
    let mut s = Supervisor::new(l.units, cfg);
    s.enable_signalfd().unwrap();
    eprintln!("pid propio: {}", std::process::id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(a[3].parse().unwrap());
    while std::time::Instant::now() < deadline { s.step(Some(std::time::Duration::from_millis(100))); }
    for (n, st) in s.status() { println!("{n}: {st}"); }
}
