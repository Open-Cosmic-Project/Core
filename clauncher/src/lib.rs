//! clauncher: lanzador con sandbox para apps y tools instaladas con SPS.
//!
//! Lee el manifiesto verificado que el motor guardó al instalar (`var/lib/sps/manifests/<id>.json`),
//! deduce de él una política y la aplica antes de `execve`: namespaces (usuario, montaje, PID, red,
//! IPC, UTS, cgroup), Landlock, `no_new_privs`, capabilities en cero y entorno limpio.
//! Si algo de eso no se puede aplicar, no se ejecuta nada (falla cerrado).

pub mod caps;
pub mod landlock;
pub mod policy;
pub mod run;
pub mod spec;

use std::fmt;

#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[macro_export]
macro_rules! bail {
    ($($t:tt)*) => { return Err($crate::Error(format!($($t)*))) };
}

/// Error con el `errno` actual y un contexto.
pub fn os_err(ctx: &str) -> Error {
    Error(format!("{ctx}: {}", std::io::Error::last_os_error()))
}
