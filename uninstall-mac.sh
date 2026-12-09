#!/usr/bin/env bash
# Desinstala Sentinel de macOS. Uso: sudo ./uninstall-mac.sh [--todo]   (--todo borra también registros, referencias y configuración)
set -euo pipefail
[ "$(uname -s)" = Darwin ] || { echo "Este desinstalador es para macOS. En Linux usa ./uninstall.sh"; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "Ejecútalo con sudo"; exit 1; }
DEST=/opt/sentinel
PY_ANOTADO="$(head -n 1 "$DEST/python" 2>/dev/null || true)"      # el Python al que se dio «Acceso total al disco»: se lee ANTES de borrar $DEST
# con PIN configurado, desinstalar Sentinel exige el PIN (si acabas de escribirlo con «sentinel pin verificar», no se repite)
if [ -x "$DEST/bin/sentinel" ]; then
  PY="${PY_ANOTADO:-/usr/bin/python3}"
  instalado() { "$PY" -I -c "import sys; sys.path.insert(0, '$DEST'); $1"; }
  if ! instalado "from sentinel import pin; sys.exit(0 if not pin.required() or pin.stop_authorized(*([pin.ALCANCE_ACEPTAR] if hasattr(pin, 'ALCANCE_ACEPTAR') else [])) else 1)"; then
    "$DEST/bin/sentinel" pin verificar || { echo "Sentinel está protegido con PIN: no se desinstala sin el PIN correcto." >&2; exit 1; }
  fi
  instalado "from sentinel import servicio; sys.exit(1 if servicio.detener() else 0)" || { echo "No pude detener Sentinel." >&2; exit 1; }
fi
# con Sentinel ya detenido: se quitan los bloqueos y se dejan a salvo las copias para deshacer los cambios
if [ -x "$DEST/bin/sentinel" ]; then
  "$DEST/bin/sentinel" despedida || echo "Aviso: no se pudieron guardar las copias para deshacer los cambios; revisa /var/lib/sentinel antes de borrarlo." >&2
  "$DEST/bin/sentinel" pin revocar >/dev/null 2>&1 || true      # ya no hace falta el permiso concedido con «pin verificar»
fi
for u in $(ps -axo uid=,command= | awk '/\/opt\/sentinel\/bin\/sentinel-barra/ {print $1}' | sort -u); do
  launchctl bootout "gui/$u/io.github.saraivaruas.sentinel.barra" >/dev/null 2>&1 || true
done
rm -f /Library/LaunchAgents/io.github.saraivaruas.sentinel.barra.plist
# si el programa se borró a mano no se pudo detener arriba: los servicios se descargan por su archivo antes de borrarlo
for p in /Library/LaunchDaemons/io.github.saraivaruas.sentinel.*.plist; do
  [ -e "$p" ] && launchctl bootout system "$p" >/dev/null 2>&1 || true
done
rm -f /Library/LaunchDaemons/io.github.saraivaruas.sentinel.*.plist /usr/local/bin/sentinel /etc/newsyslog.d/sentinel.conf
rm -rf "$DEST" /Applications/Sentinel.app
tccutil reset SystemPolicyAllFiles io.github.saraivaruas.sentinel >/dev/null 2>&1 || true      # solo el permiso de Sentinel.app; nunca uno global ni el de Python (afectaría a otros programas)
dscl . -delete /Users/_sentinel >/dev/null 2>&1 || true
dscl . -delete /Groups/_sentinel >/dev/null 2>&1 || true
pfctl -a com.apple/sentinel -F all >/dev/null 2>&1 || true      # quita los bloqueos
pfctl -a com.apple/sentinel-fw -F all >/dev/null 2>&1 || true   # y las reglas de puertos
if [ "${1:-}" = "--todo" ]; then rm -rf /var/lib/sentinel /var/log/sentinel /etc/sentinel; echo "Todo eliminado."; else echo "Programa eliminado. Se conservan /var/lib/sentinel, /var/log/sentinel y /etc/sentinel (usa --todo para borrarlos)."; fi
# «Acceso total al disco» se dio al Python de Sentinel y macOS no deja quitarlo desde aquí: hay que quitarlo a mano
echo
echo "Falta un paso a mano: en Ajustes del Sistema > Privacidad y seguridad > Acceso total al disco, quita con el botón «−» la entrada del Python que usaba Sentinel (aparece como «python3» o «Python», no como Sentinel)."
case "$PY_ANOTADO" in
  "$DEST"/*) echo "Era $PY_ANOTADO: esa entrada ya apunta a un programa borrado." ;;
  "") echo "Si diste «Acceso total al disco» a un Python para Sentinel, quítalo también, salvo que lo uses para otra cosa." ;;
  *) echo "Era $PY_ANOTADO, un Python del sistema: quita su entrada, salvo que lo uses para otra cosa." ;;
esac
