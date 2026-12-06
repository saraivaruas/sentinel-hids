#!/usr/bin/env bash
# Desinstala Sentinel v2. Uso: sudo ./uninstall.sh [--todo]   (--todo borra también registros, referencias y el usuario sentinel)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Ejecútalo con sudo"; exit 1; }
# con PIN configurado, desinstalar Sentinel exige el PIN
SB="$(command -v sentinel || true)"
if [ -n "$SB" ] && ! "$SB" pin verificar; then echo "Sentinel está protegido con PIN: no se desinstala sin el PIN correcto." >&2; exit 1; fi
systemctl disable --now sentinel-monitor.service sentinel-honeypot.service sentinel-scan.timer sentinel-report.timer sentinel-equipo.timer sentinel-identidad.timer sentinel-update.timer 2>/dev/null || true
# con el vigilante ya detenido: se quitan los bloqueos y se dejan a salvo las copias para deshacer los cambios
[ -z "$SB" ] || "$SB" despedida || echo "Aviso: no se pudieron quitar los bloqueos o guardar las copias; revisa /var/lib/sentinel antes de borrarlo." >&2
[ -z "$SB" ] || "$SB" pin revocar >/dev/null 2>&1 || true      # ya no hace falta el permiso concedido con «pin verificar»
rm -f /etc/systemd/system/sentinel-*.service /etc/systemd/system/sentinel-*.timer /usr/local/bin/sentinel /etc/logrotate.d/sentinel
rm -rf /opt/sentinel
rm -f /usr/share/applications/sentinel.desktop /usr/share/icons/hicolor/scalable/apps/sentinel.svg
rm -f /etc/xdg/autostart/sentinel-tray.desktop /usr/share/polkit-1/actions/org.sentinel.policy      # autoarranque del ícono de la bandeja y permiso de polkit
pkill -f '/opt/sentinel tray$' 2>/dev/null || true      # el ícono de la bandeja (uno por usuario con sesión abierta) sigue corriendo aunque se borre el programa
systemctl daemon-reload
ufw status 2>/dev/null | grep -q sentinel-senuelo && for p in $(ufw status numbered | grep sentinel-senuelo | awk -F'[][]' '{print $2}' | sort -rn); do yes | ufw delete "$p" >/dev/null; done || true
if [ "${1:-}" = "--todo" ]; then rm -rf /var/lib/sentinel /var/log/sentinel /etc/sentinel; userdel sentinel 2>/dev/null || true; echo "Todo eliminado."; else echo "Programa eliminado. Se conservan /var/lib/sentinel, /var/log/sentinel y /etc/sentinel (usa --todo para borrarlos)."; fi
