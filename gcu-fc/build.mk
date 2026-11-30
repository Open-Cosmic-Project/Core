# Configuración de compilación para GNU CoreUtils (Cosmic)
# Optimización estándar/agresiva y flags de seguridad.

# Banderas de optimización y arquitectura
# Usamos -O2 para un balance entre velocidad y tamaño.
# Marcamos la arquitectura objetivo para arm64.
OPTIMIZATION_FLAGS="-O2"
ARCH_FLAGS="-march=armv8-a+simd"

# Flags de seguridad
SECURITY_FLAGS="-fstack-protector-all -D_FORTIFY_SOURCE=2 -fPIE"

# Flags de compilación de GNU CoreUtils
# Se incluyen para asegurar la compatibilidad y el rendimiento.
CFLAGS="$OPTIMIZATION_FLAGS $ARCH_FLAGS $SECURITY_FLAGS -Wall -Wextra -O2 -pthread"
LDFLAGS="-pie"

# Ajuste para RISC-V (se aplicará en el script de construcción)
# RISC-V suele requerir flags específicos si se desea optimización agresiva.
# Pero para este bloque inicial, nos centramos en la base arm64.
