#!/usr/bin/env bash
# Prueba install.sh de punta a punta en una distribución limpia (se ejecuta DENTRO de un contenedor, como root):
# copiar el código → correr «./install.sh --si» → comprobar el resultado → una segunda vez sin terminal y sin --si no debe instalar paquetes.
# Uso:  docker run --rm -v "$PWD:/src:ro" fedora:latest bash /src/tests/instalador/probar.sh
# Variables (se pasan con «docker run -e»):
#   SENTINEL_SIN_ADM=1   borra el grupo «adm» antes de instalar (para probar una distribución que no lo trae; Debian y Ubuntu sí lo traen)
#   SENTINEL_ORIGEN=...  carpeta con el código (por omisión /src, montada de solo lectura)
set -euo pipefail
ORIGEN="${SENTINEL_ORIGEN:-/src}"
TRABAJO=/tmp/sentinel-prueba
ok() { echo "  ✔ $*"; }
fallo() { echo "  ✖ $*" >&2; exit 1; }

ID=""
# shellcheck source=/dev/null # /etc/os-release es el del contenedor
[ -r /etc/os-release ] && ID="$(. /etc/os-release; echo "${ID:-}")"
# shellcheck source=/dev/null
echo "== preparar ($(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-desconocida}"))"
# El código llega montado de solo lectura: se trabaja sobre una copia (y sin .git, para que cuente como instalación desde un tarball)
rm -rf "$TRABAJO"; mkdir -p "$TRABAJO"; cp -a "$ORIGEN/." "$TRABAJO/"; rm -rf "$TRABAJO/.git" "$TRABAJO/.claude"
cd "$TRABAJO"
# Esto es parte de la prueba, no del instalador: la imagen de Arch trae la base de datos de paquetes vacía, y sin ella ningún «pacman -S» encuentra nada.
if [ "$ID" = arch ]; then
  pacman -Sy --noconfirm >/dev/null 2>&1 || { sed -i '/^\[options\]/a DisableSandbox' /etc/pacman.conf; pacman -Sy --noconfirm >/dev/null; }     # sin el aislamiento de pacman si el contenedor no lo permite
fi
if [ "${SENTINEL_SIN_ADM:-0}" = 1 ]; then
  groupdel adm 2>/dev/null || true
  ! getent group adm >/dev/null || fallo "no se pudo borrar el grupo adm para la prueba"
  ok "grupo adm borrado antes de instalar"
fi

echo "== instalar con install.sh --si"
./install.sh --si >/tmp/instalacion.log 2>&1 && ok "install.sh --si termina con 0" || { cat /tmp/instalacion.log; fallo "install.sh --si falló"; }
cat /tmp/instalacion.log

echo "== comprobar"
[ -f /opt/sentinel/sentinel/core.py ] && ok "/opt/sentinel/sentinel/core.py" || fallo "falta /opt/sentinel/sentinel/core.py"
[ -e /usr/local/bin/sentinel ] && ok "/usr/local/bin/sentinel" || fallo "falta /usr/local/bin/sentinel"
getent group adm >/dev/null && ok "existe el grupo adm" || fallo "no existe el grupo adm"
[ "$(stat -c '%a %G' /etc/sentinel/sentinel.conf)" = "640 adm" ] && ok "sentinel.conf: modo 640 y grupo adm" || fallo "sentinel.conf tiene $(stat -c '%a %G' /etc/sentinel/sentinel.conf)"
id sentinel >/dev/null 2>&1 && ok "existe el usuario sentinel" || fallo "no existe el usuario sentinel"
# una orden de solo lectura que no necesita systemd
sentinel requisitos --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['requisitos']" && ok "sentinel requisitos --json funciona" || fallo "sentinel requisitos --json falló"
sentinel --help >/dev/null && ok "sentinel --help funciona"
case "$ID" in
  rocky|almalinux|rhel|ol|centos)
    # Sin EPEL, inotify-tools y Lynis no existen: el instalador tiene que haber terminado igual y explicar EPEL (y no activarlo por su cuenta)
    grep -q "EPEL" /tmp/instalacion.log && ok "el instalador menciona EPEL" || fallo "el instalador no menciona EPEL"
    ! rpm -q epel-release >/dev/null 2>&1 && ok "EPEL no se activó por su cuenta" || fallo "el instalador activó EPEL";;
esac
if [ ! -d /run/systemd/system ]; then
  grep -q "Sin systemd: qué no va a correr solo" /tmp/instalacion.log && ok "sin systemd: explica qué lanzar a mano" || fallo "sin systemd no explicó qué lanzar a mano"
fi

echo "== segunda vez, sin terminal y sin --si: no debe llamar al gestor de paquetes (como el actualizador de la 2.12.7)"
FALSOS="$(mktemp -d)"; MARCA="$FALSOS/llamado"
# shellcheck disable=SC2016 # «$0 $*» va escrito tal cual en los gestores falsos: se expande cuando ellos corren
for g in apt-get apt dnf yum pacman zypper; do printf '#!/bin/sh\necho "$0 $*" >> "%s"\nexit 1\n' "$MARCA" > "$FALSOS/$g"; chmod +x "$FALSOS/$g"; done
# SENTINEL_FAKE_MISSING hace que «falte» algo: si el instalador instalara paquetes sin que nadie lo pida, llamaría a un gestor falso
PATH="$FALSOS:$PATH" SENTINEL_FAKE_MISSING="inotifywait" ./install.sh --sin-limpiar </dev/null >/tmp/segunda.log 2>&1 && ok "la segunda ejecución termina con 0" || { cat /tmp/segunda.log; fallo "la segunda ejecución falló"; }
[ ! -e "$MARCA" ] && ok "no se llamó al gestor de paquetes" || { cat "$MARCA"; fallo "se llamó al gestor de paquetes sin que nadie lo pidiera"; }
grep -q "No se instalará ningún paquete" /tmp/segunda.log && ok "avisa de lo que falta y cómo instalarlo" || { cat /tmp/segunda.log; fallo "no explicó que no instala paquetes"; }
echo "TODO BIEN"
