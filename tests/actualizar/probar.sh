#!/usr/bin/env bash
# Prueba la actualización de la versión publicada al .deb nuevo, en una máquina con systemd de verdad y como root (lo corre la CI con sudo).
# Instala la versión anterior (con su .deb o con el install.sh de su tarball), deja estado del usuario, instala el .deb nuevo como lo hacen
# el repositorio APT y el actualizador de la 2.12.7 («apt-get install -y -o Dpkg::Options::=--force-confold <deb>») y revisa servicios,
# señuelos, clave de firma, configuración, bloqueos e integridad.
# Uso:  sudo bash tests/actualizar/probar.sh <deb|tarball> <carpeta-de-la-anterior> <deb-nuevo> <versión-nueva> [carpeta-del-repositorio]
#   <carpeta-de-la-anterior>  la que trae sentinel_<ver>_all.deb o sentinel-<ver>.tar.gz de la publicación anterior (ya verificados)
#   [carpeta-del-repositorio] de ahí sale packaging/release-key.asc para compararla; por omisión, el repositorio de este script
# Variables: SENTINEL_ESPERA=120 (segundos que se espera al monitor), SENTINEL_ESTADO=/var/lib/sentinel (para las pruebas del propio script)
set -euo pipefail
QUIEN="${0##*/}"
AQUI="$(cd "$(dirname "$0")" && pwd)"
ESPERA="${SENTINEL_ESPERA:-120}"
ESTADO="${SENTINEL_ESTADO:-/var/lib/sentinel}"
N_OK=0; DIAGNOSTICO=0
ok() { echo "  ✔ $*"; N_OK=$((N_OK + 1)); }
fallo() { echo "  ✖ $*" >&2; exit 1; }
aviso() { echo "  ! $*"; }
paso() { echo; echo "== $*"; }
sangrar() { local l; while IFS= read -r l; do echo "    ${l}"; done; }

# Si algo falla (ya con la prueba en marcha), se muestra por qué no arrancó el monitor
al_salir() {
  local rc=$?
  if [ "$rc" != 0 ] && [ "$DIAGNOSTICO" = 1 ]; then
    echo; echo "== LA PRUEBA FALLÓ: últimas líneas del monitor" >&2
    journalctl -u sentinel-monitor -n 50 --no-pager >&2 || true
    systemctl status sentinel-monitor --no-pager >&2 || true
  fi
  return "$rc"
}
trap al_salir EXIT

# --- latido: inicio (tests/test_actualizar_ci.py ejecuta este bloque) ---
version_del_latido() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("version", ""))' "${ESTADO}/heartbeat.json" 2>/dev/null || true; }
# Espera hasta $2 segundos a que el monitor esté activo y su latido diga la versión $1
esperar_monitor() {
  local t=0
  while [ "$t" -lt "$2" ]; do
    if systemctl is-active --quiet sentinel-monitor.service && [ "$(version_del_latido)" = "$1" ]; then return 0; fi
    sleep 1; t=$((t + 1))
  done
  return 1
}
# --- latido: fin ---

# El código de /opt/sentinel lo ejecuta root: solo root puede poder escribir en él (dueño root:root, sin escritura para el grupo ni para otros,
# sin permisos extendidos). Imprime lo que no cumple; los enlaces no cuentan (su modo siempre es 777 y no se usa).
ajenos_en_el_programa() {
  find /opt/sentinel -xdev ! -type l \( ! -user root -o ! -group root -o -perm /022 \) -printf '%M %u:%g %p\n' 2>/dev/null | head -n 20 || true
  if command -v getfacl >/dev/null 2>&1; then getfacl -R -s -p /opt/sentinel 2>/dev/null | sed -n 's/^# file: /con permisos extendidos (ACL): /p' | head -n 20 || true; fi
}
# Para el diagnóstico: los permisos de /opt/sentinel y de las carpetas de arriba
mostrar_permisos() {
  local r
  for r in / /opt /opt/sentinel /opt/sentinel/sentinel /opt/sentinel/sentinel/__pycache__; do [ -e "$r" ] && stat -c '%A %U:%G %n' "$r"; done
  command -v getfacl >/dev/null 2>&1 && getfacl -p /opt /opt/sentinel 2>/dev/null | grep -v '^$' || true
}

DESDE="${1:-}"
case "$DESDE" in
  deb|tarball) ;;
  *) echo "Uso: ${QUIEN} <deb|tarball> <carpeta-de-la-anterior> <deb-nuevo> <versión-nueva> [carpeta-del-repositorio]  (de dónde se instaló la anterior: «${DESDE}» no es válido)" >&2; exit 2;;
esac
[ "$#" -ge 4 ] || { echo "Faltan argumentos. Uso: ${QUIEN} <deb|tarball> <carpeta-de-la-anterior> <deb-nuevo> <versión-nueva> [carpeta-del-repositorio]" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "Hay que ejecutarlo como root (sudo bash ${QUIEN} ...)." >&2; exit 2; }
CARPETA="$(cd "$2" && pwd)"
DEB_NUEVO="$(cd "$(dirname "$3")" && pwd)/$(basename "$3")"
NUEVA="$4"
REPO="$(cd "${5:-${AQUI}/../..}" && pwd)"
[ -f "$DEB_NUEVO" ] || { echo "No existe el .deb nuevo: ${DEB_NUEVO}" >&2; exit 2; }
[ -f "${REPO}/packaging/release-key.asc" ] || { echo "No encuentro packaging/release-key.asc en ${REPO}" >&2; exit 2; }
DIAGNOSTICO=1
export DEBIAN_FRONTEND=noninteractive

# La versión anterior sale del nombre del archivo que bajó la CI
ANTERIOR=""
if [ "$DESDE" = deb ]; then
  for f in "${CARPETA}"/sentinel_*_all.deb; do [ -e "$f" ] && ANTERIOR="$(basename "$f")"; done
  ANTERIOR="${ANTERIOR#sentinel_}"; ANTERIOR="${ANTERIOR%_all.deb}"
  ARCHIVO="${CARPETA}/sentinel_${ANTERIOR}_all.deb"
else
  for f in "${CARPETA}"/sentinel-*.tar.gz; do [ -e "$f" ] && ANTERIOR="$(basename "$f")"; done
  ANTERIOR="${ANTERIOR#sentinel-}"; ANTERIOR="${ANTERIOR%.tar.gz}"
  ARCHIVO="${CARPETA}/sentinel-${ANTERIOR}.tar.gz"
fi
[ -n "$ANTERIOR" ] && [ -f "$ARCHIVO" ] || fallo "no hay ${DESDE} de la versión anterior en ${CARPETA}"
[ "$ANTERIOR" != "$NUEVA" ] || fallo "la versión anterior y la nueva son la misma (${NUEVA}): no sería una actualización"
dpkg --compare-versions "$NUEVA" gt "$ANTERIOR" || fallo "la versión nueva (${NUEVA}) no es mayor que la anterior (${ANTERIOR}) para dpkg"
# shellcheck source=/dev/null # /etc/os-release es el de la máquina
echo "Actualización ${ANTERIOR} (${DESDE}) → ${NUEVA} (.deb) en $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-?}")"
[ -d /run/systemd/system ] || fallo "esta máquina no tiene systemd en marcha: la prueba lo necesita"

paso "1. instalar la versión anterior (${ANTERIOR}) desde el ${DESDE}"
apt-get update -qq
if [ "$DESDE" = deb ]; then
  apt-get install -y -qq "$ARCHIVO" >/tmp/instalar-anterior.log 2>&1 && ok "apt-get install del .deb anterior" || { cat /tmp/instalar-anterior.log; fallo "no se pudo instalar el .deb anterior"; }
else
  # El install.sh de la 2.12.7 entiende «--si» (instalar lo que falte sin preguntar; ver su cabecera), así que no hace falta «yes |»
  EXTRAIDO="$(mktemp -d)"
  tar -xzf "$ARCHIVO" -C "$EXTRAIDO"
  DIR_TARBALL="${EXTRAIDO}/sentinel-${ANTERIOR}"
  [ -x "${DIR_TARBALL}/install.sh" ] || fallo "el tarball anterior no trae sentinel-${ANTERIOR}/install.sh"
  (cd "$DIR_TARBALL" && ./install.sh --si) >/tmp/instalar-anterior.log 2>&1 && ok "install.sh --si del tarball anterior" || { cat /tmp/instalar-anterior.log; fallo "install.sh --si falló"; }
  rm -rf "$EXTRAIDO"
fi

paso "2. comprobar la versión anterior"
esperar_monitor "$ANTERIOR" "$ESPERA" && ok "sentinel-monitor activo y su latido dice ${ANTERIOR}" || fallo "el monitor no quedó activo con el latido de ${ANTERIOR} (latido: «$(version_del_latido)»)"
HONEYPOT_ANTES="$(systemctl is-active sentinel-honeypot.service 2>/dev/null || true)"
ok "sentinel-honeypot antes: ${HONEYPOT_ANTES:-desconocido}"
TIMERS_ANTES="$(for t in sentinel-scan sentinel-report sentinel-equipo sentinel-update; do echo "${t}.timer=$(systemctl is-active "${t}.timer" 2>/dev/null || true)"; done)"
printf '%s\n' "$TIMERS_ANTES" | sangrar

paso "3. preparar el estado del usuario"
echo "# MARCA-DEL-USUARIO" >> /etc/sentinel/sentinel.conf
grep -q "MARCA-DEL-USUARIO" /etc/sentinel/sentinel.conf && ok "marca puesta en sentinel.conf"
BLOQUEO=0
if sentinel bans --help 2>&1 | grep -q -- "--horas" && sentinel bans --help 2>&1 | grep -q -- "--motivo"; then
  if sentinel bans ban 203.0.113.77 --horas 2 --motivo prueba >/tmp/bloqueo.log 2>&1; then
    BLOQUEO=1; ok "bloqueo puesto: 203.0.113.77 durante 2 horas"
  else
    cat /tmp/bloqueo.log; aviso "no se pudo poner el bloqueo en esta máquina: no se comprobará después"
  fi
else
  aviso "la versión anterior no sabe poner bloqueos con --horas y --motivo: no se comprobará"
fi
if [ "$BLOQUEO" = 1 ]; then sentinel bans | grep -q "203.0.113.77" && ok "el bloqueo aparece en «sentinel bans»" || fallo "el bloqueo recién puesto no aparece en «sentinel bans»"; fi
HUELLA_ANTES=""
if [ -f "${ESTADO}/fim_baseline.json" ]; then HUELLA_ANTES="$(sha256sum "${ESTADO}/fim_baseline.json" | cut -d' ' -f1)"; ok "huella de la referencia de integridad guardada"; else aviso "todavía no hay fim_baseline.json"; fi

echo "   -- justo antes de actualizar: permisos del programa con la versión anterior (solo informa)"
mostrar_permisos | sangrar
AJENOS_ANTES="$(ajenos_en_el_programa)"
if [ -z "$AJENOS_ANTES" ]; then ok "con la ${ANTERIOR}, solo root puede escribir en /opt/sentinel"; else aviso "con la ${ANTERIOR}, en /opt/sentinel puede escribir alguien más que root:"; printf '%s\n' "$AJENOS_ANTES" | sangrar; fi

paso "4. actualizar al .deb nuevo (${NUEVA}) como lo hace el actualizador de la 2.12.7"
apt-get install -y -o Dpkg::Options::=--force-confold "$DEB_NUEVO" >/tmp/actualizar.log 2>&1 && ok "apt-get install del .deb nuevo" || { cat /tmp/actualizar.log; fallo "la actualización falló"; }

paso "5. comprobar el resultado"
esperar_monitor "$NUEVA" "$ESPERA" && ok "sentinel-monitor activo y su latido dice ${NUEVA}" || fallo "el monitor no quedó activo con el latido de ${NUEVA} (latido: «$(version_del_latido)»)"
HONEYPOT_DESPUES="$(systemctl is-active sentinel-honeypot.service 2>/dev/null || true)"
[ "$HONEYPOT_DESPUES" = "$HONEYPOT_ANTES" ] && ok "sentinel-honeypot sigue igual (${HONEYPOT_DESPUES})" || fallo "sentinel-honeypot cambió: antes ${HONEYPOT_ANTES}, ahora ${HONEYPOT_DESPUES}"
for t in sentinel-scan sentinel-report sentinel-equipo sentinel-update; do
  systemctl is-active --quiet "${t}.timer" && ok "${t}.timer activo" || fallo "${t}.timer no está activo ($(systemctl is-active "${t}.timer" 2>/dev/null || true))"
done
VERSION_DICHA="$(sentinel status 2>/dev/null | sed -n '1s/^Sentinel \([0-9][0-9.]*\).*/\1/p' || true)"
[ "$VERSION_DICHA" = "$NUEVA" ] && ok "sentinel status dice ${NUEVA}" || fallo "sentinel status dice «${VERSION_DICHA}» y se esperaba ${NUEVA}"
[ "$(cat /opt/sentinel/origen 2>/dev/null || true)" = deb ] && ok "/opt/sentinel/origen dice deb" || fallo "/opt/sentinel/origen dice «$(cat /opt/sentinel/origen 2>/dev/null || true)»"
cmp -s "${REPO}/packaging/release-key.asc" /opt/sentinel/release-key.asc && ok "/opt/sentinel/release-key.asc es la del repositorio" || fallo "/opt/sentinel/release-key.asc no es la de packaging/release-key.asc"
[ -s /usr/share/keyrings/sentinel-archive-keyring.gpg ] && ok "el llavero de APT existe y no está vacío" || fallo "falta /usr/share/keyrings/sentinel-archive-keyring.gpg o está vacío"
grep -q "MARCA-DEL-USUARIO" /etc/sentinel/sentinel.conf && ok "sentinel.conf conserva la marca del usuario" || fallo "la actualización pisó sentinel.conf"
if [ "$BLOQUEO" = 1 ]; then sentinel bans | grep -q "203.0.113.77" && ok "el bloqueo sigue en «sentinel bans»" || fallo "se perdió el bloqueo de 203.0.113.77"; fi
if [ -n "$HUELLA_ANTES" ]; then
  [ -s "${ESTADO}/fim_baseline.json" ] && python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "${ESTADO}/fim_baseline.json" && ok "la referencia de integridad sigue y es un JSON válido" || fallo "la referencia de integridad se perdió o quedó dañada"
  [ "$(sha256sum "${ESTADO}/fim_baseline.json" | cut -d' ' -f1)" != "$HUELLA_ANTES" ] && echo "    (la huella de la referencia cambió: es lo esperado, el .deb acepta sus archivos nuevos)" || echo "    (la referencia quedó idéntica)"
fi
[ -d /var/log/sentinel/decoy ] && [ "$(stat -c %G /var/log/sentinel/decoy)" = sentinel ] && ok "la carpeta de los señuelos conserva su grupo sentinel" || fallo "la carpeta de los señuelos (/var/log/sentinel/decoy) cambió de grupo o no existe"

echo "   -- unidades de systemd: las del paquete, sin copias viejas encima"
VIEJAS=""
for f in /etc/systemd/system/sentinel-*.service /etc/systemd/system/sentinel-*.timer; do [ -e "$f" ] && VIEJAS="${VIEJAS} ${f}"; done
[ -z "$VIEJAS" ] && ok "no quedan unidades viejas en /etc/systemd/system/sentinel-*" || fallo "quedaron unidades viejas que tapan las del paquete:${VIEJAS}"
RUTA_UNIDAD="$(systemctl show -p FragmentPath --value sentinel-monitor.service)"
case "$RUTA_UNIDAD" in /lib/systemd/system/*|/usr/lib/systemd/system/*) ok "sentinel-monitor.service sale del paquete (${RUTA_UNIDAD})";; *) fallo "sentinel-monitor.service sale de ${RUTA_UNIDAD}, no del paquete";; esac
if [ -L /usr/local/bin/sentinel ] || [ -e /usr/local/bin/sentinel ]; then
  [ -e /usr/local/bin/sentinel ] && ok "/usr/local/bin/sentinel funciona ($(readlink /usr/local/bin/sentinel || echo 'no es un enlace'))" || fallo "/usr/local/bin/sentinel apunta a algo que no existe ($(readlink /usr/local/bin/sentinel))"
else
  ok "no hay /usr/local/bin/sentinel (solo /usr/bin/sentinel)"
fi

echo "   -- el programa solo lo puede cambiar root"
AJENOS="$(ajenos_en_el_programa)"
[ -z "$AJENOS" ] && ok "solo root puede escribir en /opt/sentinel" || { printf '%s\n' "$AJENOS" | sangrar; mostrar_permisos | sangrar; fallo "en /opt/sentinel puede escribir alguien más que root (su código lo ejecuta root)"; }

echo "   -- integridad: el .deb nuevo acepta solo sus archivos (C.5)"
sentinel scan --json >/tmp/scan.json 2>/tmp/scan.err || true
PROPIOS="$(python3 -I "${AQUI}/elegir.py" propios </tmp/scan.json)" || { cat /tmp/scan.err; head -c 600 /tmp/scan.json; fallo "no se pudo leer la salida de sentinel scan --json"; }
if [ -n "$PROPIOS" ]; then
  printf '%s\n' "$PROPIOS" | sangrar
  printf '%s\n' "$PROPIOS" | while IFS= read -r r; do stat -c '%A %U:%G %y %n' "$r" "$(dirname "$r")" 2>/dev/null || true; done | sangrar
  fallo "sentinel scan informa cambios de integridad en archivos de Sentinel"
fi
ok "sentinel scan no informa cambios en rutas de Sentinel"

paso "RESUMEN"
echo "  ${DESDE} ${ANTERIOR} → .deb ${NUEVA}: ${N_OK} comprobaciones bien (monitor, señuelos, temporizadores, clave, configuración, bloqueo, integridad)"
echo "TODO BIEN"
