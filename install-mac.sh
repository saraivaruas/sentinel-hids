#!/usr/bin/env bash
# Instala Sentinel en macOS (para Linux usa ./install.sh).
# Uso: sudo ./install-mac.sh [--dry-run]
#   --dry-run   muestra lo que haría sin cambiar nada
set -euo pipefail

DRY=0
for a in "$@"; do case "$a" in --dry-run) DRY=1;; -h|--help) sed -n 2,4p "$0"; exit 0;; *) echo "Opción desconocida: $a"; exit 1;; esac; done

AQUI="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/sentinel
USUARIO="${SUDO_USER:-}"
do_() { if [ "$DRY" = 1 ]; then echo "  [simulación] $*"; else "$@"; fi; }
paso() { echo; echo "== $*"; }

[ "${SENTINEL_FAKE_UNAME:-$(uname -s)}" = Darwin ] || { echo "Este instalador es para macOS. En Linux usa ./install.sh"; exit 1; }
[ "$DRY" = 1 ] || [ "$(id -u)" -eq 0 ] || { echo "Ejecútalo con sudo:  sudo ./install-mac.sh"; exit 1; }

# Sentinel corre como administrador: solo se usa un Python que un usuario corriente no pueda cambiar (no el de Homebrew).
buscar_python() {
  local p
  for p in /usr/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3; do
    [ -x "$p" ] || continue
    [ "$p" = /usr/bin/python3 ] && ! xcode-select -p >/dev/null 2>&1 && continue   # sin las herramientas de Apple es solo un aviso
    "$p" -I -c 'import sys; sys.exit(sys.version_info < (3, 8))' 2>/dev/null && { echo "$p"; return 0; }
  done
  return 1
}
# El instalador .pkg trae su propio Python (uno por tipo de procesador): así no hacen falta las herramientas de Apple.
# Una actualización desde el código conserva el Python y el icono que dejó el .pkg.
INCLUIDO="$AQUI/runtime/$(uname -m).tar.gz"; TMPPY=""
GUARDADO="$(mktemp -d)"; # al salir también se retira el permiso que concedió «pin verificar» (no debe quedar abierto tras la instalación, salga como salga)
DETENIDO=0; TERMINADO=0
# si algo falla después de detener la versión anterior, se vuelve a encender lo que haya instalado: el Mac no se queda sin vigilancia
reencender() { if [ "$DETENIDO" = 1 ] && [ "$TERMINADO" = 0 ] && [ -x "$DEST/bin/sentinel" ]; then
  echo "La instalación no terminó: vuelvo a encender Sentinel. Repite el instalador para completarla." >&2
  "$DEST/bin/sentinel" iniciar >&2 || echo "No pude encenderlo. Ejecuta:  sudo sentinel iniciar" >&2; fi; }
trap 'reencender; rm -rf "$GUARDADO"; [ "$DRY" = 1 ] || [ ! -x "$DEST/bin/sentinel" ] || "$DEST/bin/sentinel" pin revocar >/dev/null 2>&1 || true' EXIT
[ -x "$DEST/bin/sentinel-barra" ] && cp "$DEST/bin/sentinel-barra" "$GUARDADO/sentinel-barra"
if [ -f "$INCLUIDO" ] || [ -x "$DEST/runtime/bin/python3" ]; then
  if [ "$DRY" = 1 ]; then PY="$DEST/runtime/bin/python3"; echo "  [simulación] usar el Python incluido en el paquete"
  else
    TMPPY="$GUARDADO"
    if [ -f "$INCLUIDO" ]; then tar -xzf "$INCLUIDO" -C "$TMPPY"; else cp -R "$DEST/runtime" "$TMPPY/python"; fi
    PY="$TMPPY/python/bin/python3"
    "$PY" -I -c 'import ssl, sqlite3, plistlib' || { echo "El Python incluido no funciona en este equipo."; exit 1; }
  fi
else
  PY="$(buscar_python || true)"
  if [ -z "$PY" ]; then
    [ "$DRY" = 1 ] && PY=/usr/bin/python3 || { echo "Falta Python 3. Instala las herramientas de Apple con:  xcode-select --install   y vuelve a ejecutar este instalador."; exit 1; }
  fi
fi
modulo() { do_ "$PY" -I -c "import sys; sys.path.insert(0, '$DEST'); from sentinel import servicio; $1" "${@:2}"; }

# Una instalación anterior con PIN solo se reemplaza con el PIN. Una actualización ya lo comprobó y no lo vuelve a pedir.
anterior() { "$PY" -I -c "import sys; sys.path.insert(0, '$DEST'); $1"; }
if [ "$DRY" = 0 ] && [ -x "$DEST/bin/sentinel" ]; then
  if ! anterior "from sentinel import pin; sys.exit(0 if not pin.required() or pin.stop_authorized(*([pin.ALCANCE_ACEPTAR] if hasattr(pin, 'ALCANCE_ACEPTAR') else [])) else 1)"; then
    "$DEST/bin/sentinel" pin verificar || { echo "Sentinel está protegido con PIN: no se reinstala sin el PIN correcto." >&2; exit 1; }
  fi
  DETENIDO=1
  anterior "from sentinel import servicio; sys.exit(1 if servicio.detener() else 0)" || { echo "No pude detener la versión anterior." >&2; exit 1; }
fi

paso "1/5 Programa en $DEST (solo el administrador puede modificarlo)"
if [ -n "$TMPPY" ]; then echo "  Python: $DEST/runtime/bin/python3 (propio de Sentinel)"; else echo "  Python: $PY"; fi
# Con la clave pública instalada solo se aceptan actualizaciones firmadas. Se instala la del código que se está instalando (como hace dpkg con el .deb),
# para poder cambiar de clave: por la ruta de actualización ese código ya se verificó con la clave anterior; en una instalación manual el usuario
# ya confía en lo que descargó. Solo si este código no la trae se conserva la que había.
for k in "$AQUI/packaging/release-key.asc" "$DEST/release-key.asc"; do if [ -f "$k" ]; then cp "$k" "$GUARDADO/release-key.asc"; break; fi; done
# Todo se prepara en «$DEST.nuevo» y la carpeta de verdad se cambia casi de golpe: si algo falla antes del cambio, la versión anterior sigue intacta.
do_ rm -rf "$DEST.nuevo"; do_ mkdir -p "$DEST.nuevo" /usr/local/bin
if [ -f "$GUARDADO/release-key.asc" ]; then do_ install -m 644 "$GUARDADO/release-key.asc" "$DEST.nuevo/release-key.asc"; fi
do_ cp -R "$AQUI/sentinel" "$AQUI/bin" "$AQUI/yara" "$AQUI/README.md" "$AQUI/uninstall-mac.sh" "$DEST.nuevo/"
do_ find "$DEST.nuevo" -name __pycache__ -prune -exec rm -rf {} +
PYNUEVO="$PY"      # con qué Python se compila ahora; «$PY» es el que quedará anotado para después del cambio de carpeta
if [ "$DRY" = 1 ]; then
  [ "$PY" = "$DEST/runtime/bin/python3" ] && echo "  [simulación] instalar el Python incluido en $DEST/runtime"
elif [ -n "$TMPPY" ]; then mv "$TMPPY/python" "$DEST.nuevo/runtime"; PYNUEVO="$DEST.nuevo/runtime/bin/python3"; PY="$DEST/runtime/bin/python3"
fi
# se compila todo ahora: si Python lo hiciera después, Sentinel vería aparecer archivos nuevos en su propia carpeta (-d deja «$DEST» como ruta de los archivos compilados)
if [ "$DRY" = 1 ]; then echo "  [simulación] precompilar $DEST"
else "$PYNUEVO" -I -m compileall -q -d "$DEST" "$DEST.nuevo" >/dev/null 2>&1 || true; fi
if [ "$DRY" = 0 ]; then echo "$PY" > "$DEST.nuevo/python"; fi
# de qué forma se instaló: lo lee «sentinel status» y la actualización
if [ "$DRY" = 1 ]; then echo "  [simulación] anotar el origen (mac) en $DEST.nuevo/origen"; else printf 'mac\n' > "$DEST.nuevo/origen"; chmod 644 "$DEST.nuevo/origen"; fi
do_ chown -R root:wheel "$DEST.nuevo"; do_ chmod -R go-w "$DEST.nuevo"; do_ chmod -R a+rX "$DEST.nuevo"
# sin permisos extendidos (ACL) heredados de la carpeta de arriba: en macOS no se ven en los permisos normales y pueden dejar escribir a otro usuario
# en el código que ejecuta root (como hace install.sh con setfacl en Linux). «chmod -R» no sigue enlaces.
do_ chmod -R -N "$DEST.nuevo" || echo "  Aviso: no se pudieron quitar los permisos extendidos (ACL) de $DEST; revísalo después con: sentinel doctor" >&2
do_ rm -rf "$DEST.viejo"
if [ -e "$DEST" ]; then do_ mv "$DEST" "$DEST.viejo"; fi
do_ mv "$DEST.nuevo" "$DEST"
do_ rm -rf "$DEST.viejo"
do_ ln -sf "$DEST/bin/sentinel" /usr/local/bin/sentinel

paso "2/5 Configuración, estado y registros"
do_ mkdir -p /etc/sentinel
if [ -e /etc/sentinel/sentinel.conf ]; then echo "  /etc/sentinel/sentinel.conf ya existe: no se toca"; else
  do_ cp "$AQUI/packaging/macos/sentinel.conf" /etc/sentinel/sentinel.conf
  do_ sed -i '' "s/^desktop_user =.*/desktop_user = $USUARIO/" /etc/sentinel/sentinel.conf; fi
do_ chown root:admin /etc/sentinel/sentinel.conf; do_ chmod 640 /etc/sentinel/sentinel.conf
do_ install -d -m 750 -o root -g admin /var/lib/sentinel /var/log/sentinel
do_ mkdir -p /etc/newsyslog.d
do_ cp "$AQUI/packaging/macos/newsyslog.conf" /etc/newsyslog.d/sentinel.conf

# Usuario sin privilegios para los puertos señuelo (apagados hasta que los actives)
crear_usuario() {
  dscl . -read /Users/_sentinel >/dev/null 2>&1 && return 0
  local id=300
  while { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $2}' | grep -qx "$id"; do id=$((id+1)); done
  dscl . -create /Groups/_sentinel
  dscl . -create /Groups/_sentinel PrimaryGroupID "$id"
  dscl . -create /Users/_sentinel
  dscl . -create /Users/_sentinel UniqueID "$id"
  dscl . -create /Users/_sentinel PrimaryGroupID "$id"
  dscl . -create /Users/_sentinel UserShell /usr/bin/false
  dscl . -create /Users/_sentinel NFSHomeDirectory /var/empty
  dscl . -create /Users/_sentinel RealName "Sentinel (puertos señuelo)"
  dscl . -create /Users/_sentinel IsHidden 1
}
if [ "$DRY" = 1 ]; then echo "  [simulación] crear el usuario _sentinel"; else crear_usuario; fi
do_ chmod 755 /etc/sentinel
do_ chmod 751 /var/log/sentinel          # el usuario de los señuelos solo puede pasar hasta su carpeta, no listar ni leer
do_ install -d -m 770 -o root -g _sentinel /var/log/sentinel/decoy

# El panel como aplicación, para abrirlo desde el Launchpad o Aplicaciones
APP="/Applications/Sentinel.app/Contents"
do_ mkdir -p "$APP/MacOS"
do_ cp "$AQUI/packaging/macos/Info.plist" "$APP/Info.plist"
do_ cp "$AQUI/packaging/macos/abrir-panel" "$APP/MacOS/Sentinel"
do_ chmod 755 "$APP/MacOS/Sentinel"

# Icono en la barra de menú (viene compilado en el .pkg; desde el código se compila aquí. Si no se puede, Sentinel funciona igual)
BARRA=/Library/LaunchAgents/io.github.saraivaruas.sentinel.barra.plist
HECHO="$AQUI/prebuilt/sentinel-barra"
preparar_barra() {
  if [ -f "$HECHO" ]; then cp "$HECHO" "$DEST/bin/sentinel-barra"
  elif xcrun -f swiftc >/dev/null 2>&1; then xcrun swiftc -O -o "$DEST/bin/sentinel-barra" "$AQUI/packaging/macos/barra.swift"
  else [ -f "$GUARDADO/sentinel-barra" ] && cp "$GUARDADO/sentinel-barra" "$DEST/bin/sentinel-barra"; fi
}
# Carga el icono para el usuario $1 (su número). launchd responde a «bootout» antes de que el icono viejo termine de cerrarse, y un
# «bootstrap» inmediato falla: el viejo se cierra y el nuevo no aparece hasta el próximo inicio de sesión. Por eso se espera a que
# desaparezca (hasta 10 s) y, si aun así falla, se reintenta.
cargar_barra() {
  local etiqueta="gui/$1/io.github.saraivaruas.sentinel.barra"
  launchctl bootout "$etiqueta" >/dev/null 2>&1 || true
  for _ in $(seq 1 20); do launchctl print "$etiqueta" >/dev/null 2>&1 || break; sleep 0.5; done
  for _ in 1 2 3; do launchctl bootstrap "gui/$1" "$BARRA" >/dev/null 2>&1 && return 0; sleep 1; done
  return 1
}
if [ "$DRY" = 1 ]; then
  if [ -f "$HECHO" ]; then echo "  [simulación] copiar el icono ya compilado (sentinel-barra) e instalar $BARRA"; else echo "  [simulación] compilar sentinel-barra e instalar $BARRA"; fi
elif preparar_barra; then
  chmod 755 "$DEST/bin/sentinel-barra"
  cp "$AQUI/packaging/macos/barra.plist" "$BARRA"; chown root:wheel "$BARRA"; chmod 644 "$BARRA"
else echo "  Aviso: no pude preparar el icono de la barra de menú (desde el código hacen falta las herramientas de Apple: xcode-select --install)."; fi

paso "3/5 Tareas de launchd"
modulo "servicio.instalar(sys.argv[1])" "$PY"

paso "4/5 Referencia inicial de integridad"
# al reinstalar solo se aceptan los archivos de Sentinel: lo demás que haya cambiado se sigue avisando (con PIN, «accept» no vuelve a preguntarlo)
if [ -e /var/lib/sentinel/fim_baseline.json ]; then
  PROPIOS=("$DEST")
  for f in /usr/local/bin/sentinel /Library/LaunchDaemons/io.github.saraivaruas.sentinel*.plist /Library/LaunchAgents/io.github.saraivaruas.sentinel*.plist; do
    if [ -e "$f" ]; then PROPIOS+=("$f"); fi
  done
  # lo propio de Sentinel que cambió o se quitó por su cuenta (el archivo del PIN y las tareas de launchd ya retiradas) tampoco es un ataque
  SOLO=()
  [ -e /etc/sentinel/pin ] && SOLO+=("$(cd /etc/sentinel && pwd -P)/pin")
  if [ "$DRY" = 0 ]; then
    while IFS= read -r f; do [ -n "$f" ] && SOLO+=("$f"); done < <("$PY" -I -c '
import json, os
try: d = json.load(open("/var/lib/sentinel/fim_baseline.json"))
except (OSError, ValueError): d = {}
for p in d.get("files", {}):
    if p.startswith(("/Library/LaunchDaemons/", "/Library/LaunchAgents/")) and "/io.github.saraivaruas.sentinel" in p and p.endswith(".plist") and not os.path.lexists(p): print(p)
' 2>/dev/null)
  fi
  if [ ${#SOLO[@]} -gt 0 ]; then do_ "$DEST/bin/sentinel" baseline accept --solo "${SOLO[@]}" || echo "  Aviso: no se aceptaron los cambios propios anteriores (PIN y tareas retiradas); Sentinel avisará de ellos una vez."; fi
  do_ "$DEST/bin/sentinel" baseline accept "${PROPIOS[@]}" || echo "  Aviso: sin el PIN no se aceptaron los archivos nuevos; Sentinel avisará de ellos. Cuando puedas: sudo sentinel baseline accept $DEST"
else do_ "$DEST/bin/sentinel" baseline init || echo "  Aviso: no se creó la referencia. Créala con:  sudo sentinel baseline init"; fi

paso "5/5 Arrancar"
# el icono aparece ya para quien está usando el equipo (y solo, al iniciar sesión, para los demás)
if [ "$DRY" = 0 ] && [ -e "$BARRA" ] && [ -n "$USUARIO" ]; then
  cargar_barra "$(id -u "$USUARIO")" || echo "  El icono de la barra aparecerá cuando vuelvas a iniciar sesión."
fi
modulo "e = servicio.iniciar(); print(chr(10).join(e)); sys.exit(1 if e else 0)"
TERMINADO=1

echo; echo "Listo. Comprueba con:  sentinel status"
echo "Para desinstalar:  sudo $DEST/uninstall-mac.sh   (con --todo borra también configuración y registros)"
echo "Para ver todos los archivos del sistema, da «Acceso total al disco» a $PY en Ajustes > Privacidad y seguridad."
