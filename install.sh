#!/usr/bin/env bash
# Instala Sentinel v2 y las dependencias que falten (Ubuntu/Debian, Fedora/RHEL, Arch, openSUSE).
# Uso: ./install.sh [--dry-run] [--si] [--sin-dependencias] [--sin-limpiar]
#   Detecta qué tiene tu equipo, lo marca con ✔ / ✖, te pregunta y, si aceptas, pide tu contraseña de administrador (sudo) e instala lo que falta.
#   --dry-run            muestra lo que haría sin cambiar nada
#   --si                 no preguntar: instalar lo que falte (para automatizar)
#   --sin-dependencias   no instala paquetes (solo copia Sentinel)
#   --sin-limpiar        no retira los restos de la versión 1 (scripts antiguos y la línea de rc.local)
#   Los paquetes del sistema solo se instalan si lo aceptas (respondes «sí» en la terminal) o pasas --si. Sin terminal y sin --si
#   (por ejemplo, una actualización automática) Sentinel se instala igual, pero no se instala ningún paquete: se te dice qué falta y cómo ponerlo.
set -euo pipefail

DRY=0; LIMPIAR=1; DEPS=1; SI=0
for a in "$@"; do case "$a" in --dry-run) DRY=1;; --sin-dependencias) DEPS=0;; --sin-limpiar) LIMPIAR=0;; --si|-y) SI=1;; -h|--help) sed -n 2,10p "$0"; exit 0;; *) echo "Opción desconocida: $a"; exit 1;; esac; done

AQUI="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/sentinel
USUARIO="${SUDO_USER:-}"
[ -z "$USUARIO" ] && [ -n "${PKEXEC_UID:-}" ] && USUARIO="$(id -nu "$PKEXEC_UID" 2>/dev/null || true)"
[ -z "$USUARIO" ] && USUARIO=root
do_() { if [ "$DRY" = 1 ]; then echo "  [simulación] $*"; else "$@"; fi; }
paso() { echo; echo "== $*"; }

HAY_SYSTEMD=0; [ -d /run/systemd/system ] && HAY_SYSTEMD=1

# ---------- dependencias: detecta la distribución y qué falta
detectar_gestor() {
  local id like
  id="${SENTINEL_FAKE_OS:-}"; like="${SENTINEL_FAKE_LIKE:-}"
  # shellcheck source=/dev/null # /etc/os-release es del sistema donde se instala, no del proyecto
  if [ -z "$id" ] && [ -r /etc/os-release ]; then . /etc/os-release; id="${ID:-}"; like="${ID_LIKE:-}"; fi
  case " $id $like " in
    *" debian "*|*" ubuntu "*) PM=apt;;
    *" fedora "*|*" rhel "*|*" centos "*) PM=dnf;;
    *" arch "*) PM=pacman;;
    *" suse "*|*" opensuse"*) PM=zypper;;
    *) PM="";;
  esac
  # Familia dnf: «dnf» y, si no existe (CentOS 7 y similares), «yum». Con una distribución simulada se usa siempre dnf.
  GESTOR_DNF=dnf; [ -n "${SENTINEL_FAKE_OS:-}" ] || command -v dnf >/dev/null 2>&1 || ! command -v yum >/dev/null 2>&1 || GESTOR_DNF=yum
  # RHEL y derivadas (Rocky, Alma, Oracle, CentOS): inotify-tools y Lynis no están en sus repositorios base sino en EPEL. Fedora sí los trae.
  ES_RHEL=0
  case "$PM:$id" in dnf:fedora) ;; dnf:*) case " $id $like " in *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*|*" ol "*) ES_RHEL=1;; esac;; esac
}
# comando -> paquete en cada familia
paquete() {
  case "$PM:$1" in
    apt:python3) echo python3;; dnf:python3|zypper:python3) echo python3;; pacman:python3) echo python;;
    *:inotifywait) echo inotify-tools;;
    apt:notify-send) echo libnotify-bin;; dnf:notify-send|pacman:notify-send) echo libnotify;; zypper:notify-send) echo libnotify-tools;;
    apt:pkexec) echo policykit-1;; *:pkexec) echo polkit;;
    apt:ss|zypper:ss|pacman:ss) echo iproute2;; dnf:ss) echo iproute;;
    apt:ps|zypper:ps) echo procps;; dnf:ps|pacman:ps) echo procps-ng;;
    *:runuser) echo util-linux;;
    *:logrotate) echo logrotate;;
    # Cortafuegos: Sentinel bloquea con CrowdSec, ufw o iptables, y con firewalld solo si ya lo tenías activo. En Fedora/RHEL y openSUSE se instala
    # «iptables» y no «firewalld»: un firewalld recién instalado no aporta nada a Sentinel y, al activarse en el siguiente arranque, podría cerrar
    # puertos de un servidor.
    apt:firewall) echo ufw;; dnf:firewall|zypper:firewall) echo iptables;; pacman:firewall) echo iptables-nft;;
    *:lynis) echo lynis;;
  esac
}
faltan() {   # comandos que no están instalados (SENTINEL_FAKE_MISSING fuerza la lista, para pruebas)
  local c out=""
  if [ -n "${SENTINEL_FAKE_MISSING:-}" ]; then echo "$SENTINEL_FAKE_MISSING"; return; fi
  for c in python3 inotifywait notify-send pkexec ss ps runuser logrotate lynis; do command -v "$c" >/dev/null 2>&1 || out="$out $c"; done
  # motor de bloqueo: basta con tener alguno (CrowdSec, ufw, firewalld o iptables); el que se instala a falta de todos es ufw o iptables, nunca firewalld
  if ! command -v cscli >/dev/null && ! command -v ufw >/dev/null && ! command -v firewall-cmd >/dev/null && ! command -v iptables >/dev/null; then out="$out firewall"; fi
  echo "$out"
}
nombre_de() {   # nombre entendible de cada requisito
  case "$1" in
    python3) echo "Python 3";; inotifywait) echo "inotify-tools (vigilancia de archivos en vivo)";; notify-send) echo "libnotify (avisos en la pantalla)";;
    pkexec) echo "polkit (pide tu contraseña de administrador desde el panel)";; ss) echo "iproute2 (ver puertos y conexiones)";; ps) echo "procps (lista de procesos)";;
    runuser) echo "util-linux";; logrotate) echo "logrotate (rotar los registros)";; lynis) echo "Lynis (auditoría complementaria)";;
    firewall) echo "un cortafuegos (ufw o iptables)";; *) echo "$1";;
  esac
}
mostrar_requisitos() {   # $1 = lista de lo que falta; marca cada requisito con ✔ (lo tienes) o ✖ (falta)
  local c
  echo "Requisitos de Sentinel:"
  for c in python3 inotifywait notify-send pkexec ss ps runuser logrotate lynis firewall; do
    case " $1 " in *" $c "*) echo "   ✖ $(nombre_de "$c")  — falta";; *) echo "   ✔ $(nombre_de "$c")";; esac
  done
}
instalar_paquete() {   # $1 = un paquete; devuelve 0 si se instaló (en simulación, siempre)
  case "$PM" in
    apt) do_ env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$1";;
    dnf) do_ "$GESTOR_DNF" install -y "$1";;
    pacman) do_ pacman -S --noconfirm --needed "$1";;
    zypper) do_ zypper --non-interactive install "$1";;
  esac
}
orden_instalar() {   # $1 = paquetes; la orden con la que se instalan a mano en esta familia
  case "$PM" in
    apt) echo "apt-get install -y $1";; dnf) echo "$GESTOR_DNF install -y $1";; pacman) echo "pacman -S --needed $1";; zypper) echo "zypper install $1";;
  esac
}
preguntar() {   # $1 = pregunta; devuelve 0 si aceptas (Enter = sí). Sin terminal no se pregunta: se sigue (para automatizar). SENTINEL_FAKE_ANSWER sirve para las pruebas.
  # RESPUESTA_REAL queda en 1 solo si el «sí» vino de alguien: --si, una respuesta o la terminal. El «sí» por falta de terminal no cuenta.
  local r="${SENTINEL_FAKE_ANSWER:-}"
  RESPUESTA_REAL=0
  if [ -z "$r" ]; then
    [ "$SI" = 1 ] && { RESPUESTA_REAL=1; return 0; }
    [ -t 0 ] || return 0
    read -r -p "$1 [S/n]: " r || r="n"
  fi
  case "${r:-s}" in n|N|no|NO|No) return 1;; *) RESPUESTA_REAL=1; return 0;; esac
}

# Sin permisos de administrador: primero se detecta y se pregunta; la contraseña de sudo solo se pide si aceptas
if [ "$DRY" = 0 ] && [ "$(id -u)" -ne 0 ]; then
  detectar_gestor
  FALTA_INICIAL="$(faltan)"
  mostrar_requisitos "$FALTA_INICIAL"
  command -v sudo >/dev/null 2>&1 || { echo "Falta sudo: ejecuta este instalador como administrador."; exit 1; }
  echo
  if [ -n "${FALTA_INICIAL// /}" ]; then PREG="¿Instalar lo que falta y después Sentinel? Te pedirá tu contraseña de administrador."; else PREG="Todo está listo. ¿Instalar Sentinel? Te pedirá tu contraseña de administrador."; fi
  preguntar "$PREG" || { echo "No se instaló nada."; exit 0; }
  # La marca «ya aceptaste instalar paquetes» solo se pasa si alguien dijo que sí de verdad; sin terminal y sin --si se sigue sin ella (no se instala ningún paquete).
  if [ "$RESPUESTA_REAL" = 1 ]; then exec sudo env SENTINEL_ACEPTADO=1 SENTINEL_FAKE_ANSWER="" "$0" "$@"; fi
  exec sudo env SENTINEL_FAKE_ANSWER="" "$0" "$@"
fi

paso "0/8 Dependencias"
if [ "$DEPS" = 0 ]; then echo "  omitido (--sin-dependencias)"; else
  detectar_gestor
  FALTA="$(faltan)"
  [ -n "${SENTINEL_ACEPTADO:-}" ] || mostrar_requisitos "$FALTA"        # si vienes de la pregunta anterior, ya los viste
  # Instalar paquetes del sistema exige un «sí» de verdad: la marca de la pregunta anterior, --si, o una respuesta en la terminal.
  # Sin terminal y sin --si (la actualización automática de versiones viejas, p. ej.) no se instala ningún paquete.
  INSTALAR=1; SIN_RESPUESTA=0
  if [ -n "${FALTA// /}" ] && [ -z "${SENTINEL_ACEPTADO:-}" ] && [ "$DRY" = 0 ] && [ "$SI" = 0 ]; then
    r="${SENTINEL_FAKE_ANSWER:-}"
    if [ -z "$r" ]; then
      if [ -t 0 ]; then read -r -p "¿Instalar lo que falta? [S/n]: " r || r="n"; else r="n"; SIN_RESPUESTA=1; fi
    fi
    case "${r:-s}" in n|N|no|NO|No) INSTALAR=0;; esac
  fi
  if [ "$INSTALAR" = 0 ]; then
    if [ "$SIN_RESPUESTA" = 1 ]; then echo "  No se instalará ningún paquete: no hay terminal para preguntarte y no pasaste --si."; else echo "  no se instalarán las dependencias"; fi
    echo "  faltan:$FALTA"
    PAQS=""; for c in $FALTA; do p="$(paquete "$c")"; [ -n "$p" ] && PAQS="$PAQS $p"; done
    # shellcheck disable=SC2086 # $PAQS se separa en palabras a propósito: es la lista de paquetes, uno por línea para ordenarla
    PAQS="$(echo $PAQS | tr ' ' '\n' | sort -u | tr '\n' ' ')"
    echo "  Para instalarlos después:  sudo ./install.sh --si"
    if [ -n "$PM" ] && [ -n "${PAQS// /}" ]; then echo "  o con tu gestor de paquetes:  sudo $(orden_instalar "$PAQS")"; fi
    case " $FALTA " in *" python3 "*) echo "Sin Python 3 Sentinel no puede funcionar."; exit 1;; esac
    FALTA=""
  fi
  if [ -z "${FALTA// /}" ]; then [ "$INSTALAR" = 0 ] || echo "  todo está instalado"; else
    PAQS=""; for c in $FALTA; do p="$(paquete "$c")"; [ -n "$p" ] && PAQS="$PAQS $p"; done
    # shellcheck disable=SC2086 # $PAQS se separa en palabras a propósito: es la lista de paquetes, uno por línea para ordenarla
    PAQS="$(echo $PAQS | tr ' ' '\n' | sort -u | tr '\n' ' ')"
    echo "  faltan:$FALTA"
    if [ -z "$PM" ]; then echo "  No reconozco el gestor de paquetes de esta distribución: instala a mano el equivalente de:$FALTA"
    elif [ -z "${PAQS// /}" ]; then echo "  (sin paquete conocido para esta distribución)"
    else
      echo "  se instalará con $PM: $PAQS"
      # Uno por uno: si un paquete no existe en esta distribución (p. ej. inotify-tools en RHEL sin EPEL), una sola orden con todos fallaría entera.
      # Lo que no se pueda instalar se anota y se sigue; solo Python 3 es obligatorio (más abajo se comprueba).
      [ "$PM" != apt ] || do_ apt-get update -qq || echo "  Aviso: no se pudo actualizar la lista de paquetes de apt (¿sin red?); se intenta igual."
      INTENTADOS=" "; FALLARON=""
      for c in $FALTA; do
        p="$(paquete "$c")"; [ -n "$p" ] || continue
        case "$INTENTADOS" in *" $p "*) continue;; esac; INTENTADOS="$INTENTADOS$p "
        if instalar_paquete "$p"; then :; else echo "  ✖ no se pudo instalar $p"; FALLARON="$FALLARON $c"; fi
      done
      if [ -n "${FALLARON// /}" ]; then
        echo; echo "  No se pudieron instalar estos requisitos; Sentinel se instala igual, pero sin:"
        for c in $FALLARON; do echo "    - $(nombre_de "$c")"; done
        if [ "$ES_RHEL" = 1 ]; then
          echo "  inotify-tools y Lynis no vienen en los repositorios base de RHEL y sus derivadas: están en EPEL. Si ese es el motivo, activa EPEL tú (el instalador no lo hace por su cuenta):"
          echo "    Rocky, Alma u Oracle Linux:  sudo $GESTOR_DNF install epel-release"
          echo "    RHEL:  sigue la guía https://docs.fedoraproject.org/en-US/epel/"
        fi
        echo "  Cuando los tengas disponibles, instálalos con:  sudo ./install.sh --si"
      fi
    fi
  fi
fi
command -v python3 >/dev/null || [ "$DRY" = 1 ] || { echo "Falta python3 y no se pudo instalar"; exit 1; }
[ "$HAY_SYSTEMD" = 1 ] || echo "  Aviso: no hay systemd en este entorno (contenedor): se instala el programa y se omiten los servicios."
PYV=$(python3 -c 'import sys;print("%d%d"%sys.version_info[:2])' 2>/dev/null || echo 38); [ "$PYV" -ge 38 ] || { echo "Se necesita Python 3.8 o superior"; exit 1; }

paso "1/8 Grupo adm y usuario sin privilegios para los señuelos"
# Sentinel deja el estado y la configuración legibles por el grupo «adm» (core.share_with_adm), así el panel, que corre con tu usuario, puede leerlos.
# Algunas distribuciones (Fedora, RHEL, Arch, openSUSE, Alpine) no traen ese grupo: se crea como grupo del sistema.
# En la simulación (--dry-run) no se para: avisa de que la instalación de verdad se detendría aquí y sigue, para mostrar el resto.
parar_aqui() { if [ "$DRY" = 1 ]; then echo "  [simulación] la instalación de verdad se detendría aquí"; else exit 1; fi; }
hay_adm() { if command -v getent >/dev/null 2>&1; then getent group adm >/dev/null 2>&1; else grep -q '^adm:' /etc/group 2>/dev/null; fi; }   # sin getent, se mira /etc/group
if hay_adm; then echo "  el grupo adm ya existe"; else
  echo "  El grupo «adm» no existe en esta distribución: se crea (grupo del sistema). Sentinel lo usa para que el panel, que corre con tu usuario, pueda leer el estado."
  if command -v groupadd >/dev/null 2>&1; then do_ groupadd -r adm
  elif command -v addgroup >/dev/null 2>&1; then do_ addgroup -S adm
  else echo "  No encuentro cómo crear grupos (groupadd o addgroup): crea el grupo «adm» a mano y vuelve a ejecutar el instalador."; parar_aqui; fi
fi
# Tu usuario de escritorio tiene que estar en «adm» para que el panel lea el estado. Esto NUNCA se hace por ti: dar acceso a un grupo es decisión tuya.
if [ "$USUARIO" != root ] && id "$USUARIO" >/dev/null 2>&1 && ! id -nG "$USUARIO" 2>/dev/null | tr ' ' '\n' | grep -qx adm; then
  echo "  Aviso: «${USUARIO}» no está en el grupo adm, y sin eso el panel no podrá leer el estado de Sentinel. Si quieres que pueda, ejecuta:"
  echo "    sudo usermod -aG adm $USUARIO"
  echo "  y vuelve a iniciar sesión. El instalador no lo hace por ti."
fi
# Shell de «no se puede iniciar sesión»: su ruta cambia según la distribución
NOLOGIN=/bin/false
for n in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin; do if [ -x "$n" ]; then NOLOGIN="$n"; break; fi; done
if id sentinel >/dev/null 2>&1; then echo "  el usuario sentinel ya existe"
elif command -v useradd >/dev/null 2>&1; then do_ useradd --system --no-create-home --shell "$NOLOGIN" sentinel
elif command -v adduser >/dev/null 2>&1; then do_ adduser -S -D -H -s "$NOLOGIN" sentinel      # BusyBox (Alpine): no trae useradd
else echo "  No encuentro cómo crear el usuario sentinel (useradd o adduser): créalo a mano como usuario del sistema sin shell y vuelve a ejecutar el instalador."; parar_aqui; fi

paso "2/8 Programa en $DEST (solo root puede modificarlo)"
ANTERIOR="$(sed -n 's/^VERSION = "\([0-9.]*\)"/\1/p' "$DEST/sentinel/core.py" 2>/dev/null || true)"
# Con la clave pública instalada solo se aceptan actualizaciones firmadas. Se instala la del código que se está instalando (como hace dpkg con el .deb),
# para poder cambiar de clave: por la ruta de actualización ese código ya se verificó con la clave anterior; en una instalación manual el usuario
# ya confía en lo que descargó. Solo si este código no la trae se conserva la que había.
CLAVE="$(mktemp)"
for k in "$AQUI/packaging/release-key.asc" "$DEST/release-key.asc"; do if [ -f "$k" ]; then cp "$k" "$CLAVE"; break; fi; done
# Todo se prepara en «$DEST.nuevo» y la carpeta de verdad se cambia casi de golpe: si algo falla antes del cambio, la versión anterior sigue intacta.
do_ rm -rf "$DEST.nuevo"; do_ mkdir -p "$DEST.nuevo"
if [ -s "$CLAVE" ]; then do_ install -m 644 "$CLAVE" "$DEST.nuevo/release-key.asc"; fi
rm -f "$CLAVE"
do_ cp -a "$AQUI/sentinel" "$AQUI/bin" "$AQUI/yara" "$AQUI/README.md" "$DEST.nuevo/"
do_ find "$DEST.nuevo" -name __pycache__ -prune -exec rm -rf {} +
# de qué forma se instaló: lo lee «sentinel status» y la actualización, que así usa siempre el mismo formato
ORIGEN=tarball; [ -e "$AQUI/.git" ] && ORIGEN=git
do_ install -m 644 /dev/stdin "$DEST.nuevo/origen" <<<"$ORIGEN"
do_ chown -R root:root "$DEST.nuevo"; do_ chmod -R go-w "$DEST.nuevo"
# sin permisos extendidos (ACL) heredados de la carpeta de arriba: con ellos, otro usuario podría escribir en las cachés de Python que ejecuta root
if command -v setfacl >/dev/null 2>&1; then do_ setfacl -R -b "$DEST.nuevo" 2>/dev/null || true; fi
do_ rm -rf "$DEST.viejo"
if [ -e "$DEST" ]; then do_ mv "$DEST" "$DEST.viejo"; fi
do_ mv "$DEST.nuevo" "$DEST"
do_ rm -rf "$DEST.viejo"
do_ mkdir -p /usr/local/bin
do_ ln -sf "$DEST/bin/sentinel" /usr/local/bin/sentinel

paso "3/8 Configuración, estado y registros"
do_ mkdir -p /etc/sentinel
if [ -e /etc/sentinel/sentinel.conf ]; then echo "  /etc/sentinel/sentinel.conf ya existe: no se toca"; else
  do_ cp "$AQUI/etc/sentinel.conf.example" /etc/sentinel/sentinel.conf
  do_ sed -i "s/^desktop_user = .*/desktop_user = $USUARIO/" /etc/sentinel/sentinel.conf; fi
do_ chown root:adm /etc/sentinel/sentinel.conf; do_ chmod 640 /etc/sentinel/sentinel.conf
do_ install -d -m 750 -o root -g adm /var/lib/sentinel
do_ install -d -m 751 -o root -g adm /var/log/sentinel          # el usuario de los señuelos solo puede pasar hasta su carpeta, no listar ni leer
do_ install -d -m 770 -o root -g sentinel /var/log/sentinel/decoy
[ -d /usr/share/polkit-1/actions ] && do_ install -m 644 "$AQUI/packaging/polkit/org.sentinel.policy" /usr/share/polkit-1/actions/org.sentinel.policy || true
# «install -D» crea /etc/logrotate.d si no existe (equipo sin logrotate): así la regla ya queda puesta si lo instalas después, y nada falla ahora.
do_ install -D -m 644 /dev/stdin /etc/logrotate.d/sentinel <<'EOF'
/var/log/sentinel/events.jsonl {
    weekly
    maxsize 50M
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
/var/log/sentinel/decoy/honeypot.jsonl {
    su sentinel sentinel
    weekly
    maxsize 50M
    rotate 8
    compress
    missingok
    notifempty
    copytruncate
}
EOF

paso "4/8 Retirar la versión 1 (se guarda copia en /root/sentinel-v1-respaldo)"
if [ "$LIMPIAR" = 1 ]; then
  do_ mkdir -p /root/sentinel-v1-respaldo
  [ -f /etc/rc.local ] && { do_ cp -a /etc/rc.local /root/sentinel-v1-respaldo/rc.local; do_ sed -i '/sentinel-core.sh/d' /etc/rc.local; }
  for f in /usr/local/bin/sentinel-app /usr/local/bin/sentinel-fim /usr/local/bin/sentinel-honeypot /usr/share/applications/sentinel-jsr.desktop /opt/sentinel-jsr; do
    [ -e "$f" ] && do_ mv "$f" /root/sentinel-v1-respaldo/ || true; done
else echo "  omitido (--sin-limpiar)"; fi

paso "5/8 Servicios de systemd y acceso directo al panel"
do_ install -D -m 644 "$AQUI/sentinel/ui/icon.svg" /usr/share/icons/hicolor/scalable/apps/sentinel.svg
do_ install -D -m 644 "$AQUI/desktop/sentinel.desktop" /usr/share/applications/sentinel.desktop
do_ install -D -m 644 "$AQUI/desktop/sentinel-tray.desktop" /etc/xdg/autostart/sentinel-tray.desktop
command -v update-desktop-database >/dev/null && do_ update-desktop-database /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null && do_ gtk-update-icon-cache -q /usr/share/icons/hicolor || true
# Las unidades solo se copian donde existe /etc/systemd/system: en un equipo sin systemd (Alpine, Void, Devuan, un contenedor…) esa carpeta no existe y copiar fallaría
if [ -d /etc/systemd/system ]; then do_ cp "$AQUI"/systemd/*.service "$AQUI"/systemd/*.timer /etc/systemd/system/
else echo "  este equipo no tiene /etc/systemd/system: no se copian los servicios (al final se explica cómo lanzar a mano lo que hacían)"; fi
[ "$HAY_SYSTEMD" = 1 ] && do_ systemctl daemon-reload || true

paso "6/8 Referencia de integridad y del equipo"
if [ -f /var/lib/sentinel/fim_baseline.json ]; then
  # Actualización: solo se aceptan los archivos que escribe este instalador. Rehacer la referencia daría por bueno cualquier otro cambio.
  PROPIOS=("$DEST")
  for f in /usr/local/bin/sentinel /etc/logrotate.d/sentinel /etc/xdg/autostart/sentinel-tray.desktop /usr/share/applications/sentinel.desktop /usr/share/polkit-1/actions/org.sentinel.policy \
           /etc/systemd/system/sentinel-*.service /etc/systemd/system/sentinel-*.timer /etc/systemd/system/*.target.wants/sentinel-*; do
    if [ -e "$f" ]; then PROPIOS+=("$f"); fi
  done
  # con PIN configurado se pregunta una sola vez, y sirve para aceptar los archivos y para reiniciar el vigilante
  # el permiso que concede «pin autorizar» se retira siempre al terminar el instalador (incluido el reinicio del monitor del paso 7), también si falla
  [ "${DRY:-0}" = 1 ] || trap '/usr/local/bin/sentinel pin revocar >/dev/null 2>&1 || true' EXIT
  do_ timeout 120 /usr/local/bin/sentinel pin autorizar || true
  do_ /usr/local/bin/sentinel baseline accept "${PROPIOS[@]}" || echo "  Aviso: sin el PIN no se aceptaron los archivos nuevos; Sentinel avisará de ellos. Cuando puedas: sudo sentinel baseline accept $DEST"
else
  do_ /usr/local/bin/sentinel baseline init || echo "  Aviso: no se creó la referencia. Créala con:  sudo sentinel baseline init"
fi

paso "7/8 Arrancar"
[ "$HAY_SYSTEMD" = 1 ] && do_ systemctl enable --now sentinel-monitor.service sentinel-scan.timer sentinel-report.timer sentinel-equipo.timer sentinel-update.timer || echo "  (sin systemd: no arranca nada solo; al final se explica qué lanzar a mano)"
[ "$HAY_SYSTEMD" = 1 ] && do_ systemctl try-restart sentinel-monitor.service || true          # «enable --now» no reinicia el que ya corría con la versión anterior

paso "8/8 Señuelos y puertos de versiones antiguas"
# Sentinel NUNCA abre puertos: retira las reglas de señuelos que dejaron versiones anteriores. Desde la 2.2.0 los señuelos solo se
# encienden a propósito, así que al actualizar desde una de esas se dejan como estén
if [ -n "$ANTERIOR" ] && [ "$(printf '%s\n2.2.0\n' "$ANTERIOR" | sort -V | head -1)" = 2.2.0 ]; then
  [ "$HAY_SYSTEMD" = 1 ] && do_ systemctl try-restart sentinel-honeypot.service 2>/dev/null || true
  echo "  Los señuelos quedan como estaban."
else
  [ "$HAY_SYSTEMD" = 1 ] && do_ systemctl disable --now sentinel-honeypot.service 2>/dev/null || true
  echo "  Sentinel no abre ningún puerto: los señuelos quedan apagados."
fi
[ "$DRY" = 0 ] && ufw status numbered 2>/dev/null | grep -q sentinel-senuelo && for p in $(ufw status numbered | grep sentinel-senuelo | awk -F'[][]' '{print $2}' | sort -rn); do yes | ufw delete "$p" >/dev/null; done || true

# Sin systemd nada de lo que hacían las unidades corre solo: se explica qué lanzar y cuándo. No se instala cron ni nada por tu cuenta.
if [ "$HAY_SYSTEMD" = 0 ]; then
  echo; echo "== Sin systemd: qué no va a correr solo"
  echo "  Sentinel quedó instalado, pero en este equipo no hay systemd en marcha, así que NADA de esto se ejecuta por sí mismo:"
  echo "    - el monitor (vigilancia en vivo)         sentinel monitor        (déjalo corriendo siempre, como administrador)"
  echo "    - la revisión periódica (cada 30 minutos) sentinel scan --watchdog"
  echo "    - el informe semanal (lunes 08:00)        sentinel report --lynis"
  echo "    - el inventario del equipo (08:00, 16:00 y 23:00)   sentinel equipo --programado"
  echo "    - las actualizaciones (cada 6 horas)      sentinel update --auto"
  echo "  Son las mismas órdenes que usaban los servicios de systemd. Si tu sistema tiene cron, estas líneas (sudo crontab -e) lo harían; no se instalaron:"
  echo "    @reboot       /usr/local/bin/sentinel monitor >/dev/null 2>&1 &"
  echo "    */30 * * * *  /usr/local/bin/sentinel scan --watchdog"
  echo "    0 8 * * 1     /usr/local/bin/sentinel report --lynis"
  echo "    0 8,16,23 * * *  /usr/local/bin/sentinel equipo --programado"
  echo "    20 */6 * * *  /usr/local/bin/sentinel update --auto"
  echo "  (Si tu sistema usa OpenRC, runit u otro, el monitor se puede registrar como servicio con su propia herramienta.)"
fi
echo; echo "Listo. Comprueba con:  sentinel status   y   sentinel test"
echo "Panel gráfico: busca «Sentinel» en el menú de aplicaciones, o ejecuta:  sentinel ui"
