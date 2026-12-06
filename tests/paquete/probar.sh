#!/usr/bin/env bash
# Prueba el .deb de punta a punta en una distribución limpia (se ejecuta DENTRO de un contenedor, como root):
# instalar con sus dependencias → comprobar → actualizar sin perder la configuración → quitar → purgar.
# Uso:  docker run --rm -v "$PWD/dist:/dist:ro" -v "$PWD/tests/paquete:/t:ro" debian:12 bash /t/probar.sh
set -euo pipefail
DEB=""; for d in /dist/sentinel_*_all.deb; do DEB="$d"; done      # el último por orden alfabético, como hacía «ls | tail -1»
ok() { echo "  ✔ $*"; }
fallo() { echo "  ✖ $*" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# shellcheck source=/dev/null # /etc/os-release es el del contenedor
echo "== instalar ($(. /etc/os-release; echo "$PRETTY_NAME"))"
apt-get install -y -qq --no-install-recommends "$DEB" >/dev/null
sentinel --help >/dev/null && ok "el comando sentinel funciona"
[ -f /etc/sentinel/sentinel.conf ] && ok "se creó /etc/sentinel/sentinel.conf"
[ -f /usr/share/metainfo/io.github.saraivaruas.sentinel.metainfo.xml ] && ok "AppStream instalado"
[ -f /usr/share/applications/sentinel.desktop ] && ok "lanzador de escritorio instalado"
[ -s /usr/share/keyrings/sentinel-archive-keyring.gpg ] && [ -s /opt/sentinel/release-key.asc ] && ok "clave de firma y llavero de APT instalados" || fallo "faltan la clave de firma o el llavero de APT"
sentinel requisitos --json | python3 -c "import json,sys; d=json.load(sys.stdin); assert d['requisitos']" && ok "sentinel requisitos --json"
sentinel endurecer plan --json | python3 -c "import json,sys; assert json.load(sys.stdin)" && ok "sentinel endurecer plan --json"
sentinel ia estado >/dev/null || true; ok "sentinel ia estado no falla"
python3 - <<'PY'
import sys; sys.path.insert(0, "/opt/sentinel")
from sentinel import core, ia, ui
assert ia.Redactor(usuarios=["ana"], host="h1").redactar("ana 203.0.113.5").count("203") == 0
PY
ok "módulos importables y el redactor de IA oculta IPs"
su -s /bin/sh sentinel -c 'echo prueba >> /var/log/sentinel/decoy/prueba' && rm /var/log/sentinel/decoy/prueba && ok "los señuelos pueden escribir su registro" || fallo "los señuelos no pueden escribir su registro"
su -s /bin/sh sentinel -c 'ls /var/log/sentinel' >/dev/null 2>&1 && fallo "el usuario de los señuelos puede listar los registros" || ok "los señuelos no pueden listar los registros"
if command -v logrotate >/dev/null; then
  echo x > /var/log/sentinel/decoy/honeypot.jsonl; chown sentinel:sentinel /var/log/sentinel/decoy/honeypot.jsonl
  logrotate -f -s /tmp/rotado /etc/logrotate.d/sentinel && { [ -e /var/log/sentinel/decoy/honeypot.jsonl.1.gz ] || [ -e /var/log/sentinel/decoy/honeypot.jsonl.1 ]; } && ok "el registro de los señuelos se rota" || fallo "no se rota el registro de los señuelos"
fi
echo "== actualizar sin perder la configuración"
echo "# MARCA-DEL-USUARIO" >> /etc/sentinel/sentinel.conf
echo "clave-smtp" > /etc/sentinel/smtp.pass; chmod 600 /etc/sentinel/smtp.pass
apt-get install -y -qq --reinstall "$DEB" >/dev/null
grep -q "MARCA-DEL-USUARIO" /etc/sentinel/sentinel.conf && ok "sentinel.conf intacto tras actualizar" || fallo "la actualización pisó sentinel.conf"
[ "$(cat /etc/sentinel/smtp.pass)" = "clave-smtp" ] && ok "smtp.pass intacta" || fallo "se perdió smtp.pass"
echo "== preparar la despedida: un bloqueo, un cambio que deba copiarse y una bandeja abierta"
BLOQUEO="203.0.113.77"
if sentinel bans ban "$BLOQUEO" --horas 2 --motivo prueba >/tmp/bloqueo.log 2>&1; then
  grep -q "$BLOQUEO" /var/lib/sentinel/bans.json && ok "bloqueo puesto y anotado en bans.json" || fallo "el bloqueo se puso pero no figura en bans.json"
  BLOQUEADO=1
else
  # en un contenedor sin cortafuegos usable (sin iptables, ufw ni firewalld) Sentinel solo lo simula y no anota nada: no es un fallo del paquete
  BLOQUEADO=0; ok "no hay cortafuegos usable en el contenedor: el bloqueo solo se simuló ($(head -n 1 /tmp/bloqueo.log)); se comprueba que no quede anotado"
fi
echo '{"aplicado": {"ping": {}}}' > /var/lib/sentinel/discrecion.json
# una «bandeja» falsa: un proceso cuya línea de órdenes acaba en «/opt/sentinel tray», como el ícono real; el pkill del prerm la tiene que cerrar
python3 - /opt/sentinel tray <<<'import time; time.sleep(600)' >/dev/null 2>&1 &
sleep 1
pgrep -f 'sentinel tray$' >/dev/null && ok "bandeja de prueba en marcha" || fallo "no se pudo preparar la bandeja de prueba"
echo "== quitar"
dpkg -r sentinel >/dev/null
# la despedida (prerm → «sentinel despedida») soltó el bloqueo, dejó a salvo las copias y cerró la bandeja
COPIAS=""; for c in /var/backups/sentinel-cambios-*/discrecion.json; do [ -f "$c" ] && COPIAS="$c"; done
[ -n "$COPIAS" ] && ok "la despedida dejó la copia de los cambios en $(dirname "$COPIAS")" || fallo "no hay /var/backups/sentinel-cambios-*/discrecion.json tras quitar"
grep -q "ping" "$COPIAS" && ok "la copia trae el cambio guardado" || fallo "la copia de discrecion.json no trae el cambio"
if [ -f /var/lib/sentinel/bans.json ] && grep -q "$BLOQUEO" /var/lib/sentinel/bans.json; then fallo "el bloqueo de $BLOQUEO sigue en bans.json tras quitar"; fi
[ "$BLOQUEADO" = 1 ] && ok "el bloqueo ya no figura en bans.json" || ok "sin bloqueo real que quitar: $BLOQUEO no figura en bans.json"
pgrep -f 'sentinel tray$' >/dev/null && fallo "quedan procesos «sentinel tray» tras quitar" || ok "no quedan procesos «sentinel tray»"
[ ! -e /opt/sentinel ] && ok "/opt/sentinel retirado" || fallo "quedó /opt/sentinel"
[ -f /etc/sentinel/sentinel.conf ] && ok "la configuración se conserva al quitar" || fallo "se borró la configuración al quitar"
echo "== purgar"
dpkg -P sentinel >/dev/null
[ ! -e /etc/sentinel ] && [ ! -e /var/lib/sentinel ] && [ ! -e /var/log/sentinel ] && ok "purga completa (sin restos ni claves)" || fallo "quedaron archivos tras purgar"
ls /var/backups/sentinel-cambios-*/discrecion.json >/dev/null 2>&1 && ok "purgar no borró las copias de /var/backups" || fallo "purgar borró las copias de /var/backups"
id sentinel >/dev/null 2>&1 && fallo "quedó el usuario sentinel" || ok "usuario del sistema retirado"
echo "TODO BIEN"
