# clauncher

Lanza apps y tools instaladas con SPS dentro de su sandbox. Falla cerrado: si algo del aislamiento no se
puede aplicar, no ejecuta nada.

```
clauncher run [--root DIR] [--home DIR] [--allow-root] <id> [-- argumentos...]
clauncher explain <id>     # muestra la política sin aplicarla
clauncher doctor           # qué ofrece este kernel y este usuario
```

## De dónde sale la política

Del manifiesto verificado que el motor de SPS guarda al instalar: `/var/lib/sps/manifests/<id>.json`
(formato 1: `package_kind`, `meta.app_class` / `meta.tool_class`, `meta.declared_permissions`, `meta.entry`).
Sin manifiesto guardado no se lanza (reinstalar con `sps -S <id>`). Las bibliotecas no se ejecutan.

## Qué se aplica (en este orden)

1. Namespaces: usuario (si no es root), montaje, PID, IPC, UTS, cgroup y **red vacía salvo permiso `network`**.
2. Dentro: montaje privado, `/proc` propio (solo ve sus procesos), `/tmp` tmpfs privado, hostname `app-<id>`.
3. Un init mínimo (PID 1 del namespace) reenvía señales y recoge zombis; al salir mata todo lo que quede.
4. `chdir` a `~/.var/capps/<id>` (0700), `umask 077`, entorno de lista blanca (nunca `LD_*`),
   `HOME` y `XDG_*_HOME` dentro de esa carpeta. `XDG_CONFIG_DIRS` y `XDG_DATA_DIRS` apuntan a `etc/xdg` y `share` del propio paquete (más `/usr/share`), así que la configuración y los datos por omisión viajan dentro del `.sps`.
5. `no_new_privs`, **Landlock** (lectura/ejecución del sistema y del propio paquete; escritura solo en su
   carpeta de datos y `/tmp`; sin acceso a las demás apps ni a `/etc` salvo lo mínimo; TCP denegado sin
   `network`; sockets abstractos y señales hacia fuera denegados), capabilities y bounding set en cero y
   `securebits` bloqueados.
6. Cierra descriptores heredados y hace `execve`.

## Permisos que concede hoy

`network`, `display` (socket Wayland), `gpu` (`/dev/dri`), `audio`, `storage` (lectura y escritura en tu carpeta personal; arranca en la carpeta desde la que invocaste la tool si está dentro de `~`, y expone la real en `COSMIC_USER_HOME` mientras `HOME` sigue siendo su carpeta de datos. Landlock no puede excluir una subcarpeta de otra concedida, así que dentro del namespace de montaje `~/.var/capps` se tapa con un tmpfs vacío y solo se vuelve a montar en él la carpeta de datos de la propia app: las demás apps no existen para ella; si el montaje falla, el lanzamiento se aborta), `package-list` (solo lectura de `/var/lib/sps/manifests`: qué paquetes hay instalados y sus manifiestos; no abre el resto de `/var/lib/sps` ni la caché), `hardware-info` (solo lectura: CPU, modelo del device tree, DMI, pantallas, baterías y controladoras de pantalla PCI; resuelve los enlaces de `/sys/class` en cada lanzamiento porque Landlock concede por el inodo real, y no abre `/sys` entero ni los datos de red). Reservados y **no concedidos** todavía:
`camera`, `microphone`, `bluetooth`, `usb`. Cualquier otro nombre: aviso y no se concede.

## Códigos de salida

El del programa; `128 + señal` si lo mató una señal; `125` error de clauncher antes de lanzar;
`126` error dentro del sandbox antes del `execve`.

## Pendiente (siguientes rondas)

seccomp por clase, cgroup por programa, SELinux, exposición de bibliotecas (`/usr/apps/libs`) a las apps,
permisos aceptados por el usuario (hoy se concede todo lo declarado), shim para tools en `PATH`.

## Pruebas

`cargo test -p clauncher`. Las de integración lanzan apps falsas y miran qué ven desde dentro; se saltan
con aviso si el kernel/usuario no puede crear namespaces. Viven en `CLAUNCHER_TEST_DIR` o `target/tmp`
(nunca en `/tmp`, que dentro del sandbox es privado).
