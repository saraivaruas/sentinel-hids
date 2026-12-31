"""Núcleo de Sentinel: configuración, eventos, alertas, lista blanca y bloqueo temporal de IPs.

Solo usa la biblioteca estándar de Python. Las rutas se pueden cambiar con variables de entorno para probar sin permisos de administrador:
SENTINEL_CONF, SENTINEL_STATE y SENTINEL_LOG.
"""
from __future__ import annotations

import atexit
import configparser
import contextlib
import fcntl
import fnmatch
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import threading
import time
import weakref
from collections import deque
from dataclasses import asdict, dataclass, field

from . import pf, plataforma

VERSION = "2.12.11"
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_ES = {"info": "info", "low": "baja", "medium": "media", "high": "alta", "critical": "CRÍTICA"}

DEFAULTS = """
[general]
desktop_user =
notify_min = medium
; aviso en la esquina de la pantalla (se cierra solo): segundos visible; las críticas un poco más
notify_seconds = 8
; horas de silencio (HH:MM, hora local): sin avisos en la pantalla salvo las críticas. Vacío = sin silencio. Ejemplo: quiet_from = 22:00, quiet_to = 07:00
quiet_from =
quiet_to =
; corner = aviso propio en la esquina inferior derecha; system = notificación normal del escritorio
notify_style = corner
notify_seconds_critical = 15
; ventana emergente grande (con botón «Abrir panel») desde esta gravedad (never = nunca, solo avisos de esquina); máximo por minuto; segundos abierta
popup_min = never
popup_max_per_min = 3
popup_seconds = 120
journal_min = low
email_to =
email_min = high
; máximo de correos de alerta por hora (las críticas siempre salen)
email_max_per_hour = 20
ntfy_url =
ntfy_min = high
dedupe_seconds = 3600
enable_desktop = yes
enable_journal = yes

[allow]
; IPs o redes de confianza: avisan, pero no se bloquean por contraseñas fallidas ni ráfagas de páginas inexistentes. Se bloquean solo los ataques que exigen una conexión completa (tocar un señuelo, ejecutar comandos en la web, inyección SQL, salir de la carpeta, buscar archivos secretos, escáner de vulnerabilidades). Los escaneos e inundaciones solo avisan, porque su IP de origen se puede falsificar para dejarte fuera. La red local, loopback y Tailscale (protect_private = yes) nunca se bloquean
ips =
; procesos que pueden estar en escucha o leer el teclado sin generar alerta (nombre del ejecutable)
procs =
; puertos locales que se aceptan como normales aunque aparezcan nuevos (por ejemplo 3000,8080)
ports =
; rutas (con comodines) que el vigilante de archivos ignora
paths =

[ban]
backend = auto
ttl_seconds = 86400
protect_private = yes

[malware]
; antivirus y reglas YARA para las carpetas web, solo si ya están instalados (clamav / yara). auto = usarlos si existen; no = nunca
clamav = auto
yara = auto
; máximo de archivos que se mandan al antivirus en cada revisión
max_per_scan = 25

[alerts]
; Dirección https del latido externo (por ejemplo la de healthchecks.io): si Sentinel deja de avisar, ese servicio te avisa a ti
heartbeat_url =
heartbeat_seconds = 300

[weblog]
; Registros de acceso de tus sitios web (admite comodines). Si no existen, no se vigila nada.
paths = /var/log/nginx/*access*.log,/var/log/apache2/*access*.log,/var/log/httpd/*access_log
; bloquear 24 h a quien ataca (ejecución de comandos, inyección SQL, escáneres, fuerza bruta)
ban = yes
; proxies de confianza (IP o redes, separados por comas), p. ej. cloudflared o la CDN: de ellos se lee el visitante real en X-Forwarded-For. El propio equipo (127.0.0.1) siempre cuenta.
; Si declaras el proxy aquí, se bloquea al visitante real; el equipo (127.0.0.1) sin declarar solo avisa, porque su X-Forwarded-For lo puede escribir cualquiera del equipo. Los proxies nunca se bloquean. Para que el registro lo traiga en nginx: log_format ... '... "$http_user_agent" "$http_x_forwarded_for"'
proxies =
; contadores por visitante que se recuerdan a la vez (lo vencido se olvida solo; pasado el tope, se descartan los más viejos)
max_ips = 20000
window = 600
scan_404 = 30
login_fail = 15
attack_hits = 3
probe_hits = 8

[firewall]
backend = auto
allow_tcp = 80,443
allow_udp =
keep_ssh = yes
profile = custom
restrict =
ssh_limit = no
refresh_seconds = 60

[fim]
; rutas críticas (archivos o carpetas; admite comodines)
paths = /etc/passwd,/etc/shadow,/etc/group,/etc/gshadow,/etc/sudoers,/etc/sudoers.d,/etc/ssh,/etc/pam.d,/etc/ld.so.preload,/etc/rc.local,/etc/crontab,/etc/cron.d,/etc/cron.daily,/etc/cron.hourly,/etc/systemd/system,/etc/profile.d,/etc/environment,/etc/hosts,/etc/ufw,/etc/crowdsec,/etc/sentinel,/usr/local/bin,/usr/local/sbin,/opt/sentinel,/root/.ssh,/home/*/.ssh,/home/*/.bashrc,/home/*/.profile,/home/*/.config/autostart
; carpetas de aplicaciones web a vigilar (busca además puertas traseras en el contenido)
www = /var/www/html
www_exts = php,phtml,phar,php5,php7,jsp,asp,aspx,cgi,pl,sh,py
; lugares de persistencia de Linux (cron, perfiles de shell, PAM, udev…) que se vigilan siempre, además de «paths» (solo en Linux)
persistencia = yes
; rutas de esa lista fija que NO quieres vigilar (admite comodines), separadas por coma. Ej.: /etc/init.d,/home/*/.zshrc
persistencia_quitar =
; solo macOS: vigilar los archivos en vivo con FSEvents (aviso inmediato del sistema). Con «no», o si FSEvents falla, se usa el sondeo cada poll_seconds
fsevents = yes
poll_seconds = 10
; los excludes valen solo dentro de las carpetas web (www)
excludes = */node_modules/*,*/.git/*,*/cache/*,*/storage/logs/*,*/storage/framework/*,*.log,*/uploads/*,*/vendor/*
; de lo excluido en un sitio web, donde igual se revisa el código (vacío = no revisar)
codigo_en = */uploads/*,*/cache/*,*/vendor/*
hash_max_mb = 64
max_files = 300000

[hostcheck]
interval_seconds = 300
suspicious_ports = 4444,1337,31337,6667,6697,3333,5555,9050,14444
miner_names = xmrig,minerd,cpuminer,kdevtmpfsi,kinsing,ccminer,ethminer,nbminer
exec_dirs = /tmp,/var/tmp,/dev/shm,/run/user
input_ok = acpid,gdm-x-session,gdm-wayland-ses,Xorg,Xwayland,gnome-shell,gnome-session-b,systemd-logind,systemd,upowerd,thermald,libinput,gsd-power,gsd-media-keys,gsd-sharing,mutter,kwin_wayland,kwin_x11,evsieve,xdotool,rustdesk,sunshine
check_usb = yes
check_modules = yes
; revisión de archivos SUID/SGID nuevos (solo en la revisión profunda diaria)
suid_scan = yes
suid_roots =

[auth]
fail_threshold = 5
fail_window = 600
scan_ports = 12
scan_window = 60
ban_on_failures = yes
ban_on_scan = yes

[update]
; buscar versiones nuevas en GitHub (solo consulta; instalar siempre lo decides tú). check = no para no consultar nada
check = yes
; instalar solas las versiones nuevas firmadas (cada 6 horas). auto = no para decidirlo tú
auto = yes
repo = saraivaruas/sentinel-hids
; auto (o yes) = exigir la firma (SHA256SUMS.asc); sin la clave pública de Sentinel en este equipo no se instala nada; no = solo la huella SHA-256 (no recomendado)
require_signature = auto

[intel]
; de dónde sale la ubicación del atacante: auto (archivo local si existe, si no RIPEstat/RDAP), offline (solo archivo local), online, off
geo_mode = auto
; archivo MMDB local, p. ej. DB-IP City Lite (gratis): https://db-ip.com/db/download/ip-to-city-lite
geoip_db =
retention_days = 90

[packets]
; captura de paquetes (necesita root): detecta escaneos de puertos, escaneos sigilosos, inundaciones y pings masivos
enabled = yes
interface =
ban = yes
syn_scan_ports = 15
window = 60
stealth_count = 3
flood_syn = 300
flood_ping = 100
udp_scan_ports = 20
; fragmentos diminutos (nmap -f) desde un mismo origen que se toman como intento de esquivar el cortafuegos
fragment_count = 20
; orígenes distintos que se recuerdan a la vez (lo vencido se olvida solo; pasado el tope, se descartan los más viejos)
max_sources = 20000
cooldown = 600
max_pps = 30000

[honeypot]
ports = 2222,2323,3390,5900,60009
bind = 0.0.0.0
max_conn_per_ip = 20
read_timeout = 5

[smtp]
; correo por SMTP (sin necesitar el comando «mail»). La contraseña NO va aquí: sudo sentinel smtp configurar la guarda en /etc/sentinel/smtp.pass (solo root)
enabled = no
host =
port = 587
; starttls (puerto 587), ssl (puerto 465) o none (solo para un servidor local)
security = starttls
user =
sender =
; destinatarios separados por comas (vacío = general.email_to)
to =

[ia]
; asistente de IA que EXPLICA las detecciones (nunca decide ni ejecuta nada). Viene apagado. Se configura en el panel («Asistente de IA») o con: sudo sentinel ia configurar
enabled = no
; local = modelo en este mismo equipo con Ollama (nada sale de aquí) · api = servicio en la nube con tu propia clave (guardada en /etc/sentinel/ia.key)
modo = local
local_url = http://127.0.0.1:11434
local_modelo =
; anthropic u openai (también sirve cualquier servicio compatible con la API de OpenAI poniendo api_url con https://)
proveedor = anthropic
api_url =
api_modelo = claude-haiku-5-5
timeout = 60

[equipo]
; revisión completa del equipo (sentinel equipo): procesos que pueden tener conexiones externas sin generar hallazgo
conexiones_permitidas = chrome,firefox,claude,claude-desktop,cloudflared,syncthing,tailscaled,crowdsec,crowdsec-firewa,apt,apt-get,http,curl,wget,snapd,packagekitd,fwupd,gnome-software,unattended-upgr,node,python3,msmtp,git,ssh,code,dotnet
; puertos de destino típicos de shells inversas o canales de mando y control
puertos_c2 = 4444,4445,1337,31337,6666,6667,5555,9001,9050,2222,8888
; si el informe del equipo se manda por correo cuando lo ejecuta el temporizador (necesita [smtp])
enviar_correo = yes
; horas a las que se genera el informe (HH:MM, hora local, separadas por coma). Se cambia con: sudo sentinel equipo --horario 08:00,16:00,23:00
horas = 08:00,16:00,23:00
; el informe se guarda en /var/lib/sentinel/informes; cuántos se conservan
informes_max = 30

[identidad]
; interfaz cuya MAC e IP se cambian (vacío = la de la salida a internet). Ver: sentinel identidad estado
interfaz =
; cambio programado de MAC e IP, apagado por defecto. Se enciende con: sudo sentinel identidad activar --cada 2 (o desde Ajustes del panel)
activo = no
cada_horas = 2
"""


def conf_path() -> str:
    return os.environ.get("SENTINEL_CONF", "/etc/sentinel/sentinel.conf")


def state_dir() -> str:
    return os.environ.get("SENTINEL_STATE", "/var/lib/sentinel")


def log_dir() -> str:
    return os.environ.get("SENTINEL_LOG", "/var/log/sentinel")


# Valores por defecto que cambian en macOS (/etc, /var y /tmp son enlaces a /private). El resto vale igual.
DEFAULTS_MAC = """
[fim]
paths = /private/etc/passwd,/private/etc/master.passwd,/private/etc/group,/private/etc/sudoers,/private/etc/sudoers.d,/private/etc/ssh,/private/etc/pam.d,/private/etc/hosts,/private/etc/profile,/private/etc/bashrc,/private/etc/zshrc,/private/etc/zprofile,/private/etc/pf.conf,/private/etc/pf.anchors,/private/etc/periodic,/private/etc/crontab,/private/var/at/tabs,/private/etc/sentinel,/Library/LaunchDaemons,/Library/LaunchAgents,/Library/StartupItems,/usr/local/bin,/usr/local/sbin,/opt/sentinel,/private/var/root/.ssh,/Users/*/.ssh,/Users/*/.zshrc,/Users/*/.zprofile,/Users/*/.bashrc,/Users/*/.bash_profile,/Users/*/.profile,/Users/*/Library/LaunchAgents
www = /Library/WebServer/Documents,/opt/homebrew/var/www,/usr/local/var/www
excludes = */node_modules/*,*/.git/*,*/cache/*,*/storage/logs/*,*/storage/framework/*,*.log,*/uploads/*,*/vendor/*,*/.DS_Store

[weblog]
paths = /private/var/log/apache2/*access*log,/opt/homebrew/var/log/nginx/*access*.log,/usr/local/var/log/nginx/*access*.log

[firewall]
; un Mac de escritorio no ofrece servicios: no se abre ningún puerto salvo SSH si está encendido
profile = estacion
allow_tcp =

[honeypot]
; el 5900 no: en macOS es «Compartir pantalla»
ports = 2222,2323,3390,60009
"""


def load_config(path: str | None = None) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=None)
    cfg.read_string(DEFAULTS)
    if plataforma.ES_MAC:
        cfg.read_string(DEFAULTS_MAC)
    p = path or conf_path()
    if os.path.exists(p):
        cfg.read(p, encoding="utf-8")
    return cfg


SEVS = ("info", "low", "medium", "high", "critical")
# Ajustes que el panel puede cambiar: (sección, clave) -> validador. Todo lo demás se edita a mano en sentinel.conf.
EDITABLE = {
    ("general", "enable_desktop"): lambda v: v in ("yes", "no"),
    ("general", "notify_min"): lambda v: v in SEVS,
    ("general", "popup_min"): lambda v: v in SEVS or v == "never",
    ("general", "notify_seconds"): lambda v: v.isdigit() and 2 <= int(v) <= 120,
    ("general", "notify_seconds_critical"): lambda v: v.isdigit() and 2 <= int(v) <= 120,
    ("general", "notify_style"): lambda v: v in ("corner", "system"),
    ("general", "quiet_from"): lambda v: v == "" or bool(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v)),
    ("general", "quiet_to"): lambda v: v == "" or bool(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v)),
    ("general", "email_to"): lambda v: v == "" or bool(re.fullmatch(r"[\w.+-]{1,64}@[\w.-]{1,120}\.[A-Za-z]{2,}", v)),
    ("general", "ntfy_url"): lambda v: v == "" or bool(re.fullmatch(r"https://[\w.-]{1,120}(?::\d{2,5})?/[\w.~%/-]{1,120}", v)),
    ("smtp", "enabled"): lambda v: v in ("yes", "no"),
    ("smtp", "host"): lambda v: v == "" or bool(re.fullmatch(r"[A-Za-z0-9.-]{1,200}", v)),
    ("smtp", "port"): lambda v: v.isdigit() and 1 <= int(v) <= 65535,
    ("smtp", "security"): lambda v: v in ("starttls", "ssl", "none"),
    ("smtp", "user"): lambda v: v == "" or bool(re.fullmatch(r"[^\s\x00-\x1f]{1,120}", v)),
    ("smtp", "sender"): lambda v: v == "" or bool(re.fullmatch(r"[\w.+-]{1,64}@[\w.-]{1,120}\.[A-Za-z]{2,}", v)),
    ("smtp", "to"): lambda v: v == "" or all(re.fullmatch(r"[\w.+-]{1,64}@[\w.-]{1,120}\.[A-Za-z]{2,}", x.strip()) for x in v.split(",")),
    ("ia", "enabled"): lambda v: v in ("yes", "no"),
    ("ia", "modo"): lambda v: v in ("local", "api"),
    ("ia", "local_url"): lambda v: __import__("sentinel.ia", fromlist=["x"]).url_local_valida(v),
    ("ia", "local_modelo"): lambda v: __import__("sentinel.ia", fromlist=["x"]).modelo_valido(v),
    ("ia", "proveedor"): lambda v: v in ("anthropic", "openai"),
    ("ia", "api_url"): lambda v: __import__("sentinel.ia", fromlist=["x"]).url_api_valida(v),
    ("ia", "api_modelo"): lambda v: __import__("sentinel.ia", fromlist=["x"]).modelo_valido(v),
    ("equipo", "conexiones_permitidas"): lambda v: bool(re.fullmatch(r"[\w.@+-]{1,64}(,[\w.@+-]{1,64})*", v.replace(" ", ""))) or v == "",
    ("equipo", "enviar_correo"): lambda v: v in ("yes", "no"),
    ("equipo", "horas"): lambda v: bool(re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d(,([01]\d|2[0-3]):[0-5]\d){0,5}", v)),
    ("identidad", "activo"): lambda v: v in ("yes", "no"),
    ("identidad", "cada_horas"): lambda v: v.isdigit() and 1 <= int(v) <= 168,
    ("excepciones", "programas"): lambda v: __import__("sentinel.excepciones", fromlist=["x"]).lista_programas_valida(v),
    ("excepciones", "carpetas_programas"): lambda v: __import__("sentinel.excepciones", fromlist=["x"]).carpetas_programas_validas(v),
    ("excepciones", "carpetas_trabajo"): lambda v: __import__("sentinel.excepciones", fromlist=["x"]).carpetas_trabajo_validas(v),
    ("ruido", "aceptar_oficiales"): lambda v: v in ("yes", "no"),
    ("ruido", "repetir_cada_horas"): lambda v: v.isdigit() and int(v) <= 720,
    ("update", "auto"): lambda v: v in ("yes", "no"),
    ("alerts", "heartbeat_url"): lambda v: v == "" or __import__("sentinel.heartbeat", fromlist=["valid"]).valid(v),
}


def set_setting(section: str, key: str, value: str, path: str | None = None) -> None:
    """Cambia un valor de sentinel.conf (solo los de EDITABLE, validados) sin tocar el resto del archivo."""
    ok = EDITABLE.get((section, key))
    if ok is None or any(ord(c) < 32 or ord(c) == 127 for c in value) or not ok(value):      # un salto de línea dejaría el archivo ilegible
        raise ValueError(f"ajuste no permitido: {section}.{key} = {value!r}")
    path = path or conf_path()
    antes = load_config(path) if path == conf_path() else None
    txt = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
    m = re.search(rf"^\[{section}\]\s*$", txt, re.M)
    if not m:
        txt = txt.rstrip("\n") + f"\n\n[{section}]\n{key} = {value}\n"
    else:
        end = re.search(r"^\[", txt[m.end():], re.M)
        stop = m.end() + end.start() if end else len(txt)
        sec = txt[m.end():stop]
        k = re.search(rf"^{key}\s*=.*$", sec, re.M)
        sec = sec[:k.start()] + f"{key} = {value}" + sec[k.end():] if k else sec.rstrip("\n") + f"\n{key} = {value}\n" + ("\n" if end else "")
        txt = txt[:m.end()] + sec + txt[stop:]
    with open(path, "w", encoding="utf-8") as f:
        f.write(txt)
    if antes is not None:
        _olvidar_secretos(section, antes, load_config(path))


def _olvidar_secretos(section: str, antes, despues) -> None:
    """La contraseña del correo y la clave de la IA se guardaron para un servidor: si cambia, se borran y hay que volver a escribirlas."""
    if section == "smtp":
        a, d = (antes.get("smtp", "host", fallback="").strip().lower(), antes.get("smtp", "security", fallback="")), (despues.get("smtp", "host", fallback="").strip().lower(), despues.get("smtp", "security", fallback=""))
        if a[0] and (a[0] != d[0] or (d[1] == "none" != a[1])):            # otro servidor, o pasar a enviar sin cifrado
            from . import mailer
            mailer.clear_password()
    elif section == "ia":
        from . import ia
        if ia.destino(antes) != ia.destino(despues):
            ia.quitar_clave()


# ---- horas de silencio y eventos resueltos
def in_quiet(cfg, ts: float | None = None) -> bool:
    """¿Estamos dentro de las horas de silencio (hora local)? Aceptan cruzar la medianoche, p. ej. 22:00 → 07:00."""
    a, b = cfg.get("general", "quiet_from", fallback=""), cfg.get("general", "quiet_to", fallback="")
    try:
        ma = int(a[:2]) * 60 + int(a[3:5]); mb = int(b[:2]) * 60 + int(b[3:5])
    except ValueError:
        return False
    if not a or not b or ma == mb:
        return False
    lt = time.localtime(ts if ts is not None else now())
    m = lt.tm_hour * 60 + lt.tm_min
    return ma <= m < mb if ma < mb else (m >= ma or m < mb)


def resolved_path() -> str:
    return os.path.join(state_dir(), "resolved.json")


def resolved_ids() -> set[str]:
    return set((read_json(resolved_path(), {}) or {}).get("ids", []))


def event_id(e: dict) -> str:
    return f"{e.get('key')}@{int(e.get('epoch', 0))}"


def resolve_event(key: str, epoch: float) -> None:
    ids = sorted(resolved_ids() | {f"{key}@{int(epoch)}"})[-5000:]
    atomic_write_json(resolved_path(), {"ids": ids}, 0o640, share=True)


def csv(value: str) -> list[str]:
    return [x.strip() for x in (value or "").split(",") if x.strip()]


def is_root() -> bool:
    return os.geteuid() == 0


def now() -> float:
    return time.time()


def iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts or now()))


def ensure_dir(path: str, mode: int = 0o750) -> None:
    os.makedirs(path, mode=mode, exist_ok=True)


def grupo_lector() -> str:
    return "admin" if plataforma.ES_MAC else "adm"


def share_with_adm(path: str) -> None:
    """Si corre como administrador, deja el archivo legible por el grupo de administradores («adm»; «admin» en macOS), así el panel gráfico, que corre con tu usuario, puede leerlo."""
    if not is_root():
        return
    try:
        import grp
        os.chown(path, -1, grp.getgrnam(grupo_lector()).gr_gid)
    except (OSError, KeyError, ImportError):
        pass


def recorrer(raiz: str):
    """Como os.walk (de arriba abajo, sin seguir enlaces, se puede podar `dirs`) pero sin recursión: una torre de carpetas, que crea
    cualquiera, no lo rompe (hasta Python 3.11 os.walk falla con unas mil anidadas)."""
    pila = [raiz]
    while pila:
        actual = pila.pop()
        dirs, files = [], []
        try:
            with os.scandir(actual) as it:
                for e in it:
                    try:
                        es_dir = e.is_dir()
                    except OSError:
                        es_dir = False
                    (dirs if es_dir else files).append(e.name)
        except OSError:
            continue
        yield actual, dirs, files
        pila += [p for p in (os.path.join(actual, d) for d in reversed(dirs)) if not os.path.islink(p)]


def abrir_regular(path: str, st=None, seguir_enlaces: bool = False):
    """Abre para leer SOLO un archivo regular; si es otra cosa (tubo, socket, dispositivo, carpeta) o no se puede, devuelve None.

    Un tubo con nombre (FIFO) cuelga para siempre un `open()` normal y un enlace a /dev/zero llena la memoria con un `read()`; cualquiera
    puede crearlos en una carpeta suya vigilada. Por eso se comprueba el tipo ANTES de abrir y otra vez con `fstat` sobre lo ya abierto
    (O_NONBLOCK evita que un tubo que se coló entre ambos pasos bloquee, y O_NOFOLLOW que un enlace se cuele después).

    `st`: el `lstat` ya hecho; el archivo abierto debe ser el mismo (inodo y dispositivo). `seguir_enlaces`: acepta un enlace que lleva a un archivo regular."""
    try:
        previo = st if st is not None else (os.stat(path) if seguir_enlaces else os.lstat(path))
        if not stat.S_ISREG(previo.st_mode):
            return None
        marcas = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
        if not seguir_enlaces:
            marcas |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, marcas)
    except OSError:
        return None
    try:
        abierto = os.fstat(fd)
        if not stat.S_ISREG(abierto.st_mode) or (st is not None and (abierto.st_ino, abierto.st_dev) != (st.st_ino, st.st_dev)):
            os.close(fd)
            return None
        return os.fdopen(fd, "rb")
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def es_regular(path: str) -> bool:
    """¿Es un archivo regular (o un enlace que lleva a uno)? Los tubos, sockets y dispositivos no se leen nunca."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except OSError:
        return False


def texto_json(obj) -> str:
    """JSON que siempre se puede guardar en UTF-8. Un nombre de archivo con bytes inválidos se escapa y al leerlo vuelve idéntico."""
    t = json.dumps(obj, ensure_ascii=False)
    try:
        t.encode("utf-8")
    except UnicodeEncodeError:
        t = json.dumps(obj)
    return t


def texto_seguro(valor):
    """Para avisos: los bytes que no son UTF-8 (los puede poner cualquiera en un nombre de archivo o de proceso) se muestran como «\\udcff»."""
    if isinstance(valor, str):
        return valor.encode("utf-8", "backslashreplace").decode("utf-8")
    if isinstance(valor, dict):
        return {texto_seguro(k): texto_seguro(v) for k, v in valor.items()}
    if isinstance(valor, (list, tuple)):
        return [texto_seguro(v) for v in valor]
    return valor


def atomic_write_json(path: str, obj, mode: int = 0o600, share: bool = False) -> None:
    ensure_dir(os.path.dirname(path), 0o750)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"      # dos hilos no pueden escribir el mismo temporal
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(texto_json(obj))
    os.chmod(tmp, 0o640 if share and mode == 0o600 else mode)
    if share:
        share_with_adm(tmp)
    os.replace(tmp, path)


def read_json(path: str, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    """Ejecuta un comando sin shell; devuelve (código, salida)."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="surrogateescape", timeout=timeout, check=False)      # un nombre raro no puede romper la lectura
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


def mi_ip() -> str:
    """La IP con la que este equipo sale a la red ahora mismo (la que usaría para llegar a internet). No manda nada: abre un socket UDP y lee con qué dirección
    local habría salido. Cadena vacía si no hay red o algo falla (nunca lanza: esto se consulta en avisos normales, no puede tumbar una alerta)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return ""


def puerta_de_enlace(run=run) -> str:
    """La puerta de enlace (router) por donde este equipo sale a internet ahora mismo. En Linux se lee directo de «/proc/net/route» (sin ejecutar nada);
    en Mac, que no tiene esa ruta, con «route -n get default». Cadena vacía si no se pudo saber o algo falla (nunca lanza: esto se consulta en avisos
    normales, no puede tumbar una alerta)."""
    if plataforma.ES_MAC:
        try:
            m = re.search(r"gateway:\s*(\S+)", run(["route", "-n", "get", "default"], 5)[1])
            return m.group(1) if m else ""
        except Exception:
            return ""
    try:
        with open("/proc/net/route", encoding="utf-8") as f:
            next(f)      # cabecera
            for ln in f:
                campos = ln.split()
                if len(campos) > 2 and campos[1] == "00000000":          # destino 0.0.0.0: la ruta por defecto
                    return socket.inet_ntoa(bytes.fromhex(campos[2])[::-1])
    except (OSError, ValueError, StopIteration):
        pass
    return ""


@dataclass
class Event:
    sev: str
    source: str
    kind: str
    msg: str
    key: str = ""
    data: dict = field(default_factory=dict)
    ts: str = field(default_factory=iso)
    epoch: float = field(default_factory=now)

    def line(self) -> str:
        return f"[{self.ts[11:19]}] {SEV_ES[self.sev]:>7} · {self.source}/{self.kind} · {self.msg}"


def valor_de_lista(tipo: str, valor: str) -> bool:
    """¿Se puede añadir tal cual a la lista blanca? Es una lista separada por comas en un archivo de texto: un nombre de proceso (que elige
    quien lo ejecuta) con una coma o un salto de línea colaría varias entradas, o ajustes enteros."""
    if not valor or valor != valor.strip() or len(valor) > 300 or "," in valor or any(ord(c) < 32 or ord(c) == 127 for c in valor):
        return False
    if tipo == "port":
        return valor.isdigit() and 1 <= int(valor) <= 65535
    if tipo == "ip":
        try:
            ipaddress.ip_network(valor, strict=False)
        except ValueError:
            return False
    return True


class Allow:
    """Listas blancas: IPs/redes, procesos, puertos y rutas que no deben generar alertas ni bloqueos."""

    PROTECTED = ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7", "100.64.0.0/10"]

    # Ataques que se bloquean aunque la IP esté en «[allow] ips»: exigen una conexión completa (el señuelo, HTTP), así que su IP de origen no se puede falsificar.
    # Las contraseñas fallidas y las ráfagas de 404 NO están aquí: el dueño puede equivocarse de clave y quedarse fuera de su propio servidor.
    CLAROS = {"senuelo", "web_rce", "web_sqli", "web_traversal", "web_secretos", "web_escaner"}
    # Escaneos e inundaciones: la IP de origen se puede falsificar (nmap -S/-D, SYN flood), y bloquearla dejaría fuera al dueño. Desde la lista solo avisan y quedan en el expediente.
    ESCANEOS = {"escaneo_puertos", "escaneo_puertos_lento", "escaneo_syn", "escaneo_sigiloso", "escaneo_udp", "fragmentacion", "inundacion_syn"}

    def __init__(self, cfg: configparser.ConfigParser):
        self.red: list = []          # (a) redes protegidas (protect_private): avisan y nunca se bloquean
        self.expediente_local = cfg.getboolean("allow", "expediente_red_local", fallback=True)
        self.lista: list = []        # (b) «[allow] ips», la lista del usuario: avisan, y solo se bloquean ante un ataque claro
        self.nets = []               # (a) + (b)
        for destino, nets in ((self.lista, csv(cfg.get("allow", "ips", fallback=""))),
                              (self.red, self.PROTECTED if cfg.getboolean("ban", "protect_private", fallback=True) else [])):
            for n in nets:
                try:
                    destino.append(ipaddress.ip_network(n, strict=False))
                except ValueError:
                    pass
        self.nets = self.lista + self.red
        self.procs = set(csv(cfg.get("allow", "procs", fallback="")))
        self.ports = {int(p) for p in csv(cfg.get("allow", "ports", fallback="")) if p.isdigit()}
        self.paths = csv(cfg.get("allow", "paths", fallback=""))
        self._fija_t, self._fija_mi_ip, self._fija_gw = 0.0, "", ""    # caché de la excepción fija (este equipo, su router): ver _actualizar_fija

    @staticmethod
    def _en(ip: str, nets: list) -> bool:
        try:
            a = ipaddress.ip_address(ip.split("%")[0].strip("[]"))
        except ValueError:
            return True  # algo que no es una IP nunca se bloquea
        return any(a in n for n in nets if n.version == a.version)

    def ip_protected(self, ip: str) -> bool:
        """(a) o (b): la dirección no se trata como un atacante cualquiera (ruido de red local, avisos de acceso...). No dice si se bloquea: para eso, `se_bloquea`."""
        return self._en(ip, self.nets)

    def red_protegida(self, ip: str) -> bool:
        """(a): red local, loopback, Tailscale (protect_private). Nunca se bloquea."""
        return self._en(ip, self.red)

    def _actualizar_fija(self) -> None:
        """Refresca la IP propia y la puerta de enlace cada 5 min: ambas se consultan con un comando o un socket, y esto se mira en cada aviso —
        no puede repetir esa consulta cientos de veces por minuto. 5 min es sobrado frente a cada cuánto rota la identidad (horas)."""
        t = time.time()
        if t - self._fija_t > 300:
            self._fija_t, self._fija_mi_ip, self._fija_gw = t, mi_ip(), puerta_de_enlace()

    def excepcion_fija(self, ip: str) -> bool:
        """Nunca se bloquea, tenga o no activado `protect_private`: loopback, la IP que tiene este equipo ahora mismo y su puerta de enlace (router)."""
        try:
            a = ipaddress.ip_address(ip.split("%")[0].strip("[]"))
        except ValueError:
            return False
        if a.is_loopback:
            return True
        self._actualizar_fija()
        return ip == self._fija_mi_ip or ip == self._fija_gw

    def en_lista(self, ip: str) -> bool:
        """(b): está en `[allow] ips` y no en una red protegida."""
        return not self.red_protegida(ip) and self._en(ip, self.lista)

    def sin_expediente(self, ip: str, kind: str) -> bool:
        """¿No se abre expediente para esta IP y este tipo de ataque? Los señuelos, ataques claros y escaneos lo abren también para la lista y la red local
        (queda la trazabilidad; no cambia si se bloquea). Este mismo equipo, nunca. Con «[allow] expediente_red_local = no», la red protegida tampoco."""
        if kind not in self.CLAROS | self.ESCANEOS:
            return self.ip_protected(ip)
        try:
            if ipaddress.ip_address(ip.split("%")[0]).is_loopback:
                return True
        except ValueError:
            pass
        return not self.expediente_local and self.red_protegida(ip)

    def se_bloquea(self, ip: str, claro: bool = False) -> bool:
        """¿Se puede bloquear? Este equipo y su puerta de enlace nunca, pase lo que pase; una red protegida tampoco; una IP de la lista del usuario solo ante un ataque claro."""
        if self.excepcion_fija(ip) or self.red_protegida(ip):
            return False
        return claro or not self.en_lista(ip)

    def nota_proteccion(self, ip: str, claro: bool = False) -> str:
        """Texto para los avisos: dice la verdad sobre si la IP se bloquea. `claro`: el ataque es de los que se bloquean aunque la IP esté en la lista del usuario
        (quien llama lo pasa solo si de verdad va a pedir el bloqueo)."""
        if self.excepcion_fija(ip):
            return " (no se bloquea nunca: es este equipo o su puerta de enlace)"
        if self.red_protegida(ip):
            return " (no se bloqueó: es de una red protegida)"
        if self.en_lista(ip):
            return " (se bloqueó aunque está en tu lista de IPs permitidas: es un ataque claro)" if claro else " (no se bloqueó: está en tu lista de IPs permitidas)"
        return ""

    def path_ignored(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, p) for p in self.paths)


# detecciones del equipo que describen un estado que permanece (no una actividad en curso)
ESTADOS_FIJOS = {"puerto_nuevo", "puerto_expuesto", "usuario_nuevo", "usb_nuevo", "modulo_nuevo", "reinicio_pendiente", "borrado_en_cache", "suid_nuevo"}


_AVISADORES: "weakref.WeakSet[Alerter]" = weakref.WeakSet()


def _vaciar_colas_al_salir() -> None:
    """Un comando de una sola vez (sentinel scan, la CLI) emite y termina: antes de salir se espera a que se envíen los avisos pendientes."""
    limite = time.monotonic() + 8
    for a in list(_AVISADORES):
        a.esperar_cola(max(0.0, limite - time.monotonic()))


atexit.register(_vaciar_colas_al_salir)


INTERVALOS_CRITICOS = (3600, 21600, 86400)      # una crítica que sigue igual: a la hora, a las 6 y después cada 24 horas
TOPE_DEDUPE = 5000


class Alerter:
    """Registra cada evento (JSONL), lo manda al journal y, según su gravedad, al escritorio, al correo o a ntfy. Evita repetir el mismo aviso."""

    def __init__(self, cfg: configparser.ConfigParser | None = None, quiet: bool = False):
        self.cfg = cfg or load_config()
        self.quiet = quiet
        self.lock = threading.RLock()
        self._pop: deque = deque()
        self.last_popup: threading.Thread | None = None
        self.dedupe: dict[str, list] = {}
        self.path = os.path.join(log_dir(), "events.jsonl")
        self._dedupe_path = os.path.join(state_dir(), "dedupe.json")
        self.dedupe = read_json(self._dedupe_path, {}) or {}
        # Los envíos lentos (correo, celular, ventanas) salen por una cola que atiende un hilo aparte: así un servicio caído no frena a los detectores
        self._cv = threading.Condition()
        self._cola: list[Event] = []
        self._ocupado = False
        self._hilo: threading.Thread | None = None
        self.descartados = 0                  # avisos de poca gravedad que no se enviaron por cola llena (siguen en el registro)
        self._pant: deque = deque()           # cuándo salieron los últimos avisos en pantalla
        self._resumen = 0                     # avisos en pantalla que no se mostraron por pasar el tope por minuto
        self._resumen_sev = "info"
        _AVISADORES.add(self)

    def _min(self, name: str) -> int:
        v = self.cfg.get("general", name, fallback="high")
        return 99 if v in ("never", "nunca", "off", "no") else SEV.get(v, 3)

    def emit(self, sev: str, source: str, kind: str, msg: str, key: str | None = None, **data) -> Event | None:
        with self.lock:
            return self._emit(sev, source, kind, msg, key, data)

    def _emit(self, sev: str, source: str, kind: str, msg: str, key: str | None, data: dict) -> Event | None:
        msg, key, data = texto_seguro(msg), texto_seguro(key), texto_seguro(data)
        ev = Event(sev, source, kind, msg, key or f"{source}:{kind}:{msg}", data)
        win = self.cfg.getint("general", "dedupe_seconds", fallback=3600)
        if source == "fim" or (source == "host" and kind in ESTADOS_FIJOS):
            # algo que sigue igual (un archivo cambiado, un puerto, un USB) se anota una vez y no se repite cada hora
            win = max(win, self.cfg.getint("ruido", "repetir_cada_horas", fallback=168) * 3600)
        prev = self.dedupe.get(ev.key)
        nivel, calladas = 0, 0
        if SEV[sev] >= SEV["critical"]:
            # lo crítico no se agrupa como repetido cada hora, pero tampoco se repite en cada pasada: mientras siga igual
            # vuelve a avisar a la hora, a las 6 horas, a las 24 horas y después cada 24 horas, contando las veces que se calló
            win = 172800
            if prev and len(prev) > 2 and prev[2] > 0:          # (si antes era menos grave, que ahora sea crítica es una escalada: avisa)
                nivel = prev[2]
                visto = prev[3] if len(prev) > 3 else prev[0]
                intervalo = INTERVALOS_CRITICOS[min(nivel - 1, len(INTERVALOS_CRITICOS) - 1)]
                if ev.epoch - visto > 2 * intervalo:
                    nivel = 0                                   # dejó de verse un buen rato: es otro episodio
                elif ev.epoch - prev[0] < intervalo:
                    prev[1] += 1
                    if len(prev) > 3:
                        prev[3] = ev.epoch
                    self._save_dedupe()
                    return None
                else:
                    calladas = max(0, prev[1] - 1)
            nivel += 1
            if calladas:
                ev.msg += f" (se repitió {calladas} {'vez' if calladas == 1 else 'veces'} desde el último aviso)"
                ev.data["repeticiones_calladas"] = calladas
        elif prev and ev.epoch - prev[0] < win:
            prev[1] += 1
            if len(prev) > 3:
                prev[3] = ev.epoch
            self._save_dedupe()
            return None
        self.dedupe[ev.key] = [ev.epoch, 1, nivel, ev.epoch, win]
        self._prune()
        self._save_dedupe()
        self._write(ev)
        if not self.quiet:
            self._encolar(ev)
        return ev

    # ---------- cola de envíos
    def _encolar(self, ev: Event) -> None:
        """Pone el aviso en la cola de envíos. Si está llena se descarta lo de menor gravedad; lo crítico nunca se pierde en silencio."""
        tope = max(1, self.cfg.getint("general", "cola_max", fallback=200))
        with self._cv:
            if len(self._cola) >= tope:
                i = min(range(len(self._cola)), key=lambda j: (SEV[self._cola[j].sev], j))
                viejo = self._cola[i]
                if SEV[viejo.sev] < SEV["critical"] and SEV[viejo.sev] <= SEV[ev.sev]:
                    del self._cola[i]
                    self.descartados += 1
                elif SEV[ev.sev] < SEV["critical"]:
                    self.descartados += 1
                    return                         # el nuevo es el de menor gravedad: no entra
                # todo lo que hay es crítico y llega otra crítica: la cola se pasa del tope antes que perder una
            self._cola.append(ev)
            if not self._hilo or not self._hilo.is_alive():
                self._hilo = threading.Thread(target=self._bucle_envios, name="sentinel-avisos", daemon=True)
                self._hilo.start()
            self._cv.notify_all()

    def _bucle_envios(self) -> None:
        while True:
            with self._cv:
                if not self._cola:
                    self._cv.notify_all()
                    self._cv.wait(timeout=5 if self._resumen else 30)
                    if not self._cola and not self._resumen:
                        self._hilo = None
                        return                     # sin trabajo: el hilo se retira (se vuelve a crear con el siguiente aviso)
                ev = self._cola.pop(0) if self._cola else None
                self._ocupado = True
            try:
                if ev is not None:
                    self._channels(ev)
                self._soltar_resumen()
            except Exception:                      # un fallo de un canal no puede matar el hilo de envíos
                pass
            finally:
                with self._cv:
                    self._ocupado = False
                    self._cv.notify_all()

    def esperar_cola(self, timeout: float = 5.0) -> bool:
        """Espera a que se envíen los avisos pendientes (al salir de un comando y en las pruebas). True si la cola quedó vacía."""
        fin = time.monotonic() + timeout
        with self._cv:
            while self._cola or self._ocupado:
                resto = fin - time.monotonic()
                if resto <= 0 or not (self._hilo and self._hilo.is_alive()):
                    return not (self._cola or self._ocupado)
                self._cv.wait(timeout=resto)
            return True

    def _pantalla_libre(self, ev: Event) -> bool:
        """Tope de avisos en pantalla (notificación o ventana) por minuto, para que una avalancha no tape el escritorio. Lo crítico siempre pasa."""
        t = now()
        while self._pant and t - self._pant[0] > 60:
            self._pant.popleft()
        tope = self.cfg.getint("general", "notify_max_per_min", fallback=8)
        if ev.sev != "critical" and tope > 0 and len(self._pant) >= tope:
            self._resumen += 1
            if SEV[ev.sev] > SEV[self._resumen_sev]:
                self._resumen_sev = ev.sev
            return False
        self._pant.append(t)
        return True

    def _soltar_resumen(self) -> None:
        """Cuando vuelve a haber sitio, un solo aviso en pantalla dice cuántos quedaron sin mostrar."""
        if not self._resumen:
            return
        t = now()
        while self._pant and t - self._pant[0] > 60:
            self._pant.popleft()
        tope = self.cfg.getint("general", "notify_max_per_min", fallback=8)
        if tope > 0 and len(self._pant) >= tope:
            return
        n, sev = self._resumen, self._resumen_sev
        self._resumen, self._resumen_sev = 0, "info"
        self._pant.append(t)
        if self.cfg.getboolean("general", "enable_desktop", fallback=True):
            self.desktop(Event(sev, "sentinel", "resumen", f"y {n} avisos más (están en el registro y en el panel de Sentinel)"))

    def olvidar(self, sobra) -> None:
        """Quita de la memoria de repetidos las claves para las que `sobra(clave)` es cierto: si vuelve a pasar, se avisa otra vez."""
        with self.lock:
            claves = {k for k in self.dedupe if sobra(k)}
            for k in claves:
                del self.dedupe[k]
            if claves:
                self._save_dedupe(claves)

    @staticmethod
    def _vigente(e: list, t: float) -> bool:
        """¿Sigue dentro de su ventana de repetidos? (la ventana va guardada en cada entrada; sin ella, una hora)"""
        ultima = max(e[0], e[3]) if len(e) > 3 else e[0]
        return t - ultima < (e[4] if len(e) > 4 else 3600)

    def _prune(self) -> None:
        """Si la memoria pasa de 5000 claves, primero se tira lo vencido según su ventana y solo si hace falta lo más viejo."""
        if len(self.dedupe) <= TOPE_DEDUPE:
            return
        t = now()
        for k in [k for k, e in self.dedupe.items() if not self._vigente(e, t)]:
            del self.dedupe[k]
        if len(self.dedupe) > TOPE_DEDUPE:
            viejas = sorted(self.dedupe.items(), key=lambda kv: kv[1][0])[:len(self.dedupe) - TOPE_DEDUPE * 9 // 10]
            for k, _ in viejas:
                self.dedupe.pop(k, None)

    @staticmethod
    def _valida(e) -> bool:
        return isinstance(e, list) and len(e) >= 2 and all(isinstance(x, (int, float)) for x in e)

    def _save_dedupe(self, quitar=()) -> None:
        """Guarda la memoria de repetidos. El monitor, la CLI y el temporizador la comparten: con un candado se lee lo que hay en disco,
        se fusiona (para cada clave gana la fecha más nueva) y se escribe, para que uno no pise lo que anotó otro."""
        try:
            ensure_dir(os.path.dirname(self._dedupe_path), 0o750)
            with open(self._dedupe_path + ".lock", "a") as cand:
                os.chmod(self._dedupe_path + ".lock", 0o600)
                fcntl.flock(cand, fcntl.LOCK_EX)
                disco = read_json(self._dedupe_path, {})
                for k, d in (disco.items() if isinstance(disco, dict) else ()):
                    if k in quitar or not self._valida(d):
                        continue
                    m = self.dedupe.get(k)
                    if m is None or (d[0], d[3] if len(d) > 3 else 0, d[1]) > (m[0], m[3] if len(m) > 3 else 0, m[1]):
                        self.dedupe[k] = d
                self._prune()
                atomic_write_json(self._dedupe_path, self.dedupe)
        except OSError:
            pass

    def _write(self, ev: Event) -> None:
        try:
            ensure_dir(os.path.dirname(self.path), 0o750)
            new = not os.path.exists(self.path)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(asdict(ev), ensure_ascii=False) + "\n")
            if new:
                os.chmod(self.path, 0o640)
            if new or os.stat(self.path).st_gid == 0:
                share_with_adm(self.path)
        except OSError:
            pass

    def _channels(self, ev: Event) -> None:
        n = SEV[ev.sev]
        if self.cfg.getboolean("general", "enable_journal", fallback=True) and n >= self._min("journal_min") and shutil.which("logger"):
            prio = {"info": "info", "low": "notice", "medium": "warning", "high": "err", "critical": "crit"}[ev.sev]
            run(["logger", "-t", "sentinel", "-p", f"auth.{prio}", ev.line()], 5)
        silencio = in_quiet(self.cfg) and ev.sev != "critical"          # de noche solo las críticas suenan en la pantalla (el registro, el correo y el celular siguen igual)
        en_pantalla = self.cfg.getboolean("general", "enable_desktop", fallback=True) and not silencio
        if en_pantalla and (n >= self._min("notify_min") or n >= self._min("popup_min")) and self._pantalla_libre(ev):
            if n >= self._min("notify_min"):
                self.desktop(ev)
            if n >= self._min("popup_min"):
                self.popup(ev)
        if n >= self._min("email_min"):
            self._email(ev)
        url = self.cfg.get("general", "ntfy_url", fallback="")
        if url and n >= self._min("ntfy_min") and shutil.which("curl"):
            run(["curl", "-s", "-m", "8", "-H", f"Title: Sentinel {SEV_ES[ev.sev]}", "-H", f"Priority: {'urgent' if n >= 4 else 'high'}", "-d", ev.line(), url], 12)

    def _email(self, ev: Event) -> None:
        """Correo de alerta: por SMTP propio si está configurado (en segundo plano y con tope por hora); si no, el comando «mail» como antes."""
        from . import mailer
        body = ev.line() + "\n" + json.dumps(ev.data, ensure_ascii=False, indent=1)
        subject = f"[Sentinel {SEV_ES[ev.sev]}] {ev.kind}"
        if mailer.configured(self.cfg):
            if ev.sev != "critical":
                now_ = now()
                self._mails = [t for t in getattr(self, "_mails", []) if now_ - t < 3600]
                if len(self._mails) >= self.cfg.getint("general", "email_max_per_hour", fallback=20):
                    return
                self._mails.append(now_)
            threading.Thread(target=mailer.send, args=(self.cfg, subject, body), daemon=True).start()
        elif self.cfg.get("general", "email_to", fallback="") and shutil.which("mail"):
            try:
                subprocess.run(["mail", "-s", subject, self.cfg.get("general", "email_to")], input=body, text=True, timeout=15, check=False)
            except (OSError, subprocess.SubprocessError):
                pass

    def desktop_target(self) -> tuple[str, int] | None:
        user = self.cfg.get("general", "desktop_user", fallback="")
        try:
            if user:
                return user, pwd.getpwnam(user).pw_uid
            if not is_root():
                return pwd.getpwuid(os.geteuid()).pw_name, os.geteuid()
            if plataforma.ES_MAC:
                uid = os.stat("/dev/console").st_uid          # quien tiene la pantalla delante (root = nadie ha iniciado sesión)
                return (pwd.getpwuid(uid).pw_name, uid) if uid >= 500 else None
            for uid in sorted(int(d) for d in os.listdir("/run/user") if d.isdigit()):
                if uid >= 1000 and os.path.exists(f"/run/user/{uid}/bus"):
                    return pwd.getpwuid(uid).pw_name, uid
        except (OSError, KeyError):
            pass
        return None

    @staticmethod
    def desktop_env(uid: int) -> dict:
        """Variables que necesita una ventana gráfica lanzada desde un servicio para aparecer en la sesión del usuario (X11 o Wayland)."""
        env = {"XDG_RUNTIME_DIR": f"/run/user/{uid}", "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}
        try:
            w = sorted(f for f in os.listdir(f"/run/user/{uid}") if f.startswith("wayland-") and not f.endswith(".lock"))
            if w:
                env["WAYLAND_DISPLAY"] = w[0]
        except OSError:
            pass
        try:
            x = sorted((int(f[1:]) for f in os.listdir("/tmp/.X11-unix") if f.startswith("X") and f[1:].isdigit()))
            if x:
                env["DISPLAY"] = f":{x[0]}"
        except OSError:
            pass
        try:
            home = pwd.getpwuid(uid).pw_dir
        except KeyError:
            home = ""
        for xa in (f"/run/user/{uid}/gdm/Xauthority", os.path.join(home, ".Xauthority")):
            if os.path.exists(xa):
                env["XAUTHORITY"] = xa
                break
        return env

    def popup_cmd(self, ev: Event, user: str, uid: int, root: bool) -> list[str]:
        """Comando de la ventana emergente. --no-markup: el texto (que puede venir de un atacante) no se interpreta como formato."""
        crit = ev.sev == "critical"
        secs = self.cfg.getint("general", "popup_seconds", fallback=120)
        text = f"{ev.msg}\n\nMódulo: {ev.source}/{ev.kind}\nHora: {ev.ts[:19].replace('T', ' ')}"
        z = ["zenity", "--question", "--no-markup", "--title", f"Sentinel · ALERTA {SEV_ES[ev.sev]}", "--text", text[:900], "--width=540",
             "--icon-name=" + ("dialog-error" if crit else "dialog-warning"), "--ok-label=Abrir panel", "--cancel-label=Cerrar"]
        if secs > 0 and not crit:
            z.append(f"--timeout={secs}")
        env = [f"{k}={v}" for k, v in self.desktop_env(uid).items()]
        return ["runuser", "-u", user, "--", "env", *env, *z] if root else ["env", *env, *z]

    def popup(self, ev: Event, force: bool = False) -> bool:
        """Muestra una ventana emergente de alerta con botón para abrir el panel. Limita cuántas aparecen por minuto."""
        if not shutil.which("osascript" if plataforma.ES_MAC else "zenity"):
            return False
        tgt = self.desktop_target()
        if not tgt:
            return False
        t = now()
        while self._pop and t - self._pop[0] > 60:
            self._pop.popleft()
        if not force and len(self._pop) >= self.cfg.getint("general", "popup_max_per_min", fallback=3):
            return False
        self._pop.append(t)
        user, uid = tgt
        cmd = (self.popup_mac_cmd if plataforma.ES_MAC else self.popup_cmd)(ev, user, uid, is_root())
        self.last_popup = threading.Thread(target=self._spawn_popup, args=(cmd, user, uid), daemon=True)
        self.last_popup.start()
        return True

    @staticmethod
    def en_sesion_mac(cmd: list[str], user: str, uid: int, root: bool) -> list[str]:
        """Ejecuta un comando en la pantalla del usuario (un servicio de root no la ve)."""
        return ["launchctl", "asuser", str(uid), "sudo", "-u", user, *cmd] if root else cmd

    def popup_mac_cmd(self, ev: Event, user: str, uid: int, root: bool) -> list[str]:
        """Ventana de alerta de macOS con botón «Abrir panel». El texto (que puede venir de un atacante) va como argumento, no dentro del guion."""
        crit = ev.sev == "critical"
        secs = self.cfg.getint("general", "popup_seconds", fallback=120)
        texto = f"{ev.msg}\n\nMódulo: {ev.source}/{ev.kind}\nHora: {ev.ts[:19].replace('T', ' ')}"[:900]
        cierre = f" giving up after {secs}" if secs > 0 and not crit else ""
        guion = ('display dialog (item 2 of argv) with title (item 1 of argv) buttons {"Cerrar", "Abrir panel"} default button "Cerrar" with icon '
                 + ("stop" if crit else "caution") + cierre)
        cmd = ["osascript", "-e", "on run argv", "-e", guion, "-e", "end run", "--", f"Sentinel · ALERTA {SEV_ES[ev.sev]}", texto]
        return self.en_sesion_mac(cmd, user, uid, root)

    def _spawn_popup(self, cmd: list[str], user: str, uid: int) -> None:
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=3600, check=False)
        except (OSError, subprocess.SubprocessError):
            return
        if plataforma.ES_MAC:
            if r.returncode == 0 and b"Abrir panel" in (r.stdout or b""):
                try:
                    subprocess.Popen(self.en_sesion_mac(["open", "-a", "Sentinel"], user, uid, is_root()), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                except OSError:
                    pass
            return
        if r.returncode == 0:      # pulsó «Abrir panel»
            env = [f"{k}={v}" for k, v in self.desktop_env(uid).items()]
            opener = ["runuser", "-u", user, "--", "env", *env, "sentinel", "ui"] if is_root() else ["env", *env, "sentinel", "ui"]
            try:
                subprocess.Popen(opener, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            except OSError:
                pass

    def toast_cmd(self, ev: Event, user: str, uid: int, root: bool) -> list[str]:
        secs = self.cfg.getint("general", "notify_seconds_critical" if ev.sev in ("high", "critical") else "notify_seconds", fallback=8)
        t = ["sentinel", "toast", "--sev", ev.sev, "--seg", str(max(2, secs)), "--titulo", f"Sentinel · {SEV_ES[ev.sev]}", ev.msg[:300]]
        env = [f"{k}={v}" for k, v in self.desktop_env(uid).items()]
        return ["runuser", "-u", user, "--", "env", *env, *t] if root else ["env", *env, *t]

    @staticmethod
    def aviso_mac_cmd(titulo: str, texto: str, user: str, uid: int, root: bool) -> list[str]:
        """Notificación de macOS. El título y el texto van como argumentos, nunca dentro del guion: el mensaje puede traer
        texto de un atacante y no debe poder ejecutarse."""
        cmd = ["osascript", "-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)", "-e", "end run", "--", titulo, texto]
        return ["launchctl", "asuser", str(uid), "sudo", "-u", user, *cmd] if root else cmd

    def desktop(self, ev: Event) -> None:
        tgt = self.desktop_target()
        if not tgt:
            return
        user, uid = tgt
        if plataforma.ES_MAC:
            run(self.aviso_mac_cmd(f"Sentinel · {SEV_ES[ev.sev]}", ev.msg[:300], user, uid, is_root()), 10)
            return
        if self.cfg.get("general", "notify_style", fallback="corner") == "corner" and shutil.which("sentinel"):
            from . import toast                     # aviso propio en la esquina inferior derecha (se cierra solo)
            if toast.available():
                try:
                    subprocess.Popen(self.toast_cmd(ev, user, uid, is_root()), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                    return
                except OSError:
                    pass
        if not shutil.which("notify-send"):
            return
        secs = self.cfg.getint("general", "notify_seconds_critical" if ev.sev in ("high", "critical") else "notify_seconds", fallback=8)
        # -t: milisegundos visible (el aviso se cierra solo); queda en el historial de notificaciones del escritorio
        base = ["notify-send", "-a", "Sentinel", "-t", str(max(2, secs) * 1000), "-i", "dialog-warning" if ev.sev in ("high", "critical") else "security-medium",
                "-u", "normal", f"Sentinel · {SEV_ES[ev.sev]}", ev.msg[:300]]
        env = f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"
        if is_root():
            run(["runuser", "-u", user, "--", "env", env, *base], 6)
        else:
            e = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=f"unix:path=/run/user/{uid}/bus")
            try:
                subprocess.run(base, env=e, timeout=6, capture_output=True, check=False)
            except (OSError, subprocess.SubprocessError):
                pass


def _lineas_desde_el_final(f, trozo: int = 65536):
    """Las líneas del archivo de la última a la primera, leyéndolo por partes desde el final (sin cargarlo entero)."""
    f.seek(0, os.SEEK_END)
    pos = f.tell()
    resto = b""
    while pos > 0:
        n = min(trozo, pos)
        pos -= n
        f.seek(pos)
        partes = (f.read(n) + resto).split(b"\n")
        resto = partes[0]
        yield from reversed(partes[1:])
    yield resto


def read_events(since: float = 0, min_sev: str = "info", limit: int = 0, path: str | None = None) -> list[dict]:
    """Eventos del registro, del más antiguo al más nuevo. Con `limit` se lee desde el final y se corta al juntar los últimos que cumplen."""
    p = path or os.path.join(log_dir(), "events.jsonl")
    out = []

    def vale(ln) -> dict | None:
        try:
            e = json.loads(ln)
        except ValueError:
            return None
        if isinstance(e, dict) and e.get("epoch", 0) >= since and SEV.get(e.get("sev"), 0) >= SEV[min_sev]:
            return e
        return None
    try:
        if limit > 0:
            with open(p, "rb") as f:
                for ln in _lineas_desde_el_final(f):
                    if ln.strip() and (e := vale(ln)) is not None:
                        out.append(e)
                        if len(out) >= limit:
                            break
            out.reverse()
            return out
        with open(p, encoding="utf-8") as f:
            for ln in f:
                if (e := vale(ln)) is not None:
                    out.append(e)
    except OSError:
        return []
    return out


class Banner:
    """Bloquea IPs de forma temporal, nunca las protegidas (red local, loopback, Tailscale, lista blanca)."""

    def __init__(self, cfg: configparser.ConfigParser, alerter: Alerter, allow: Allow, intel=None):
        self.cfg, self.alerter, self.allow, self.intel = cfg, alerter, allow, intel
        self.path = os.path.join(state_dir(), "bans.json")
        self.bans: dict = {}
        self._firma: bytes | None = None
        self._turno = threading.RLock()
        self._refrescar()

    def _estado_disco(self) -> bytes:
        """El contenido tal cual: el número de archivo, la fecha y el tamaño pueden repetirse entre dos cambios seguidos."""
        try:
            with open(self.path, "rb") as f:
                return f.read()
        except OSError:
            return b""

    def _refrescar(self) -> None:
        """Relee la lista si otro proceso la cambió (el vigilante y «sentinel ban/unban» comparten el archivo)."""
        firma = self._estado_disco()
        if firma != self._firma:
            self.bans, self._firma = (read_json(self.path, {}) or {}) if firma else {}, firma

    def _guardar(self) -> None:
        atomic_write_json(self.path, self.bans, share=True)
        self._firma = self._estado_disco()

    @contextlib.contextmanager
    def _exclusivo(self):
        """Un solo proceso e hilo a la vez cambia la lista, partiendo siempre de lo último guardado."""
        with self._turno:
            candado = None
            try:
                ensure_dir(os.path.dirname(self.path), 0o750)
                # solo el administrador: quien puede abrir el candado, aunque sea para leer, puede tomarlo y dejar parado al vigilante
                candado = os.fdopen(os.open(self.path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600), "w")
                os.fchmod(candado.fileno(), 0o600)
                fcntl.flock(candado, fcntl.LOCK_EX)
            except OSError:
                pass                    # sin permiso para escribir tampoco se va a guardar nada
            try:
                self._refrescar()
                yield
            finally:
                if candado:
                    candado.close()

    def backend(self) -> str:
        """Motor de bloqueo: en macOS, pf. En Linux, CrowdSec si está activo; si no firewalld, ufw o iptables (en ese orden)."""
        b = self.cfg.get("ban", "backend", fallback="auto")
        if b != "auto":
            return b
        if plataforma.ES_MAC:
            return "pf" if shutil.which("pfctl") else "none"
        active = lambda u: run(["systemctl", "is-active", u], 5)[1].strip().split("\n")[-1] == "active"
        if shutil.which("cscli") and active("crowdsec"):
            return "crowdsec"
        if shutil.which("firewall-cmd") and active("firewalld"):
            return "firewalld"
        try:
            ufw_on = "ENABLED=yes" in open("/etc/ufw/ufw.conf", encoding="utf-8").read()
        except OSError:
            ufw_on = False
        if shutil.which("ufw") and ufw_on:
            return "ufw"
        return "iptables" if shutil.which("iptables") else "none"

    @staticmethod
    def _cmds(be: str, ip: str, ttl: int) -> tuple[list[str], list[str] | None]:
        """(comando para bloquear, comando para desbloquear) de cada motor."""
        v6 = ":" in ip
        if be == "pf":
            return pf.tabla("add", ip), pf.tabla("delete", ip)
        if be == "crowdsec":
            return ["cscli", "decisions", "add", "--ip", ip, "--duration", f"{ttl}s", "--type", "ban"], ["cscli", "decisions", "delete", "--ip", ip]
        if be == "firewalld":
            rule = f'rule family="{"ipv6" if v6 else "ipv4"}" source address="{ip}" drop'
            return ["firewall-cmd", f"--add-rich-rule={rule}", f"--timeout={ttl}"], ["firewall-cmd", f"--remove-rich-rule={rule}"]
        if be == "iptables":
            t = "ip6tables" if v6 else "iptables"
            return [t, "-I", "INPUT", "1", "-s", ip, "-m", "comment", "--comment", "sentinel", "-j", "DROP"], [t, "-D", "INPUT", "-s", ip, "-m", "comment", "--comment", "sentinel", "-j", "DROP"]
        # «prepend» pone la regla delante de las demás en IPv4 y en IPv6 («insert 1» falla con IPv6)
        return ["ufw", "prepend", "deny", "from", ip, "to", "any", "comment", "sentinel"], ["ufw", "delete", "deny", "from", ip, "to", "any"]

    @staticmethod
    def _ufw_regla(ip: str) -> str | None:
        """De quién es la regla de ufw que ya habla de todo lo que venga de esa IP: «» no hay, «sentinel» la puso Sentinel, «usuario» es de otra persona.
        None: no se pudo preguntar a ufw."""
        rc, out = run(["ufw", "show", "added"], 20)
        if rc != 0:
            return None
        for linea in out.splitlines():
            m = re.match(r"ufw (?:allow|deny|reject|limit)(?: in)?(?: log(?:-all)?)? from (\S+)(?: to any)?( comment '(.*)')?\s*$", linea.strip())
            try:
                if m and ipaddress.ip_network(m.group(1), strict=False) == ipaddress.ip_network(ip, strict=False):
                    return "sentinel" if m.group(3) == "sentinel" else "usuario"
            except ValueError:
                continue
        return ""

    def ban(self, ip: str, reason: str, ttl: int | None = None, manual: bool = False, claro: bool = False) -> bool:
        """`claro`: ataque que se bloquea aunque la IP esté en `[allow] ips`. El bloqueo manual sigue negándose a bloquear cualquier IP protegida."""
        with self._exclusivo():
            return self._ban(ip, reason, ttl, manual, claro)

    def _ban(self, ip: str, reason: str, ttl: int | None, manual: bool, claro: bool = False) -> bool:
        ttl = ttl or self.cfg.getint("ban", "ttl_seconds", fallback=86400)
        if manual and self.allow.ip_protected(ip) or not self.allow.se_bloquea(ip, claro):
            self.alerter.emit("info", "ban", "protegida", f"{ip} no se bloquea (red protegida o en lista blanca): {reason}", key=f"protegida:{ip}")
            return False
        cur = self.bans.get(ip)
        if cur and cur["until"] > now():
            return False
        be = self.backend()
        if not is_root() or be == "none":
            self.alerter.emit("medium", "ban", "simulado", f"Se habría bloqueado {ip} por {ttl // 3600} h ({reason}); falta permiso de administrador o motor de bloqueo", key=f"sim:{ip}")
            return False
        if be == "ufw" and self._ufw_regla(ip) == "usuario":
            # añadir la nuestra cambiaría la suya, y al caducar la borraríamos: no se toca
            self.alerter.emit("medium", "ban", "regla_propia", f"{ip} no se bloquea porque ya tienes una regla de ufw sobre esa dirección («ufw show added»): {reason}", key=f"regla:{ip}")
            return False
        cmd, _ = self._cmds(be, ip, ttl)
        if be == "crowdsec":
            cmd += ["--reason", f"sentinel: {reason}"[:180]]
        error = pf.preparar(run, state_dir()) if be == "pf" else ""
        rc, out = (1, error) if error else run(cmd, 20)
        if rc != 0:
            self.alerter.emit("high", "ban", "fallo", f"No se pudo bloquear {ip}: {out.strip()[:160]}", key=f"banfail:{ip}")
            return False
        if be == "pf":
            run(["pfctl", "-k", ip], 20)  # corta también las conexiones que ya tenía abiertas
        self.bans[ip] = {"until": now() + ttl, "reason": reason, "backend": be, "since": iso()}
        self._guardar()
        where = self.intel.geo_text(ip) if self.intel else ""
        if self.intel:
            self.intel.ban_started(ip, now() + ttl, reason, be, manual)
        self.alerter.emit("high", "ban", "bloqueada", f"IP {ip}{f' ({where})' if where else ''} bloqueada por {ttl // 3600} h con {be}: {reason}", key=f"ban:{ip}:{int(now() // 60)}", ip=ip, ttl=ttl)
        return True

    def reafirmar(self) -> list[str]:
        """Vuelve a poner los bloqueos vigentes que el sistema olvidó: pf (macOS), iptables y firewalld no los conservan al reiniciar."""
        if not is_root():
            return []
        with self._exclusivo():
            activos = {ip: b for ip, b in self.bans.items() if b["until"] > now()}
            repuestos = []
            en_pf = [ip for ip, b in activos.items() if b.get("backend") == "pf"]
            if en_pf:
                rc, info = run(["pfctl", "-s", "info"], 20)
                if rc == 0 and "Status: Enabled" not in info and f"<{pf.TABLA}>" in run(["pfctl", "-a", pf.ANCLA, "-sr"], 20)[1]:      # reglas aún cargadas con pf apagado: «pfctl -d» (tras un reinicio no queda nada cargado)
                    self.alerter.emit("high", "ban", "pf_apagado", "pf estaba apagado con bloqueos de IP vigentes (alguien ejecutó «pfctl -d»): se vuelve a encender", key="banfail:pf_apagado")
                error = pf.preparar(run, state_dir())
                if error:
                    self.alerter.emit("high", "ban", "fallo", f"No pude reponer los bloqueos: {error}", key="banfail:pf")
                else:
                    repuestos += [ip for ip in en_pf if run(pf.tabla("add", ip), 20)[0] == 0]
            for ip, b in activos.items():
                be = b.get("backend")
                if be not in ("iptables", "firewalld"):
                    continue
                cmd, undo = self._cmds(be, ip, max(60, int(b["until"] - now())))
                if be == "iptables":
                    consulta = ["-C" if x == "-D" else x for x in undo]
                else:
                    consulta = ["firewall-cmd", undo[1].replace("--remove-rich-rule=", "--query-rich-rule=", 1)]
                if run(consulta, 20)[0] == 1 and run(cmd, 20)[0] == 0:        # 1 = «esa regla no está»
                    repuestos.append(ip)
            return repuestos

    def _puestos(self, be: str) -> set | None:
        """Direcciones que el cortafuegos tiene bloqueadas con la marca de Sentinel. None: no se pudo leer."""
        if be == "ufw":
            salidas = [(run(["ufw", "show", "added"], 20), r"ufw deny(?: in)? from (\S+)(?: to any)? comment 'sentinel'$")]
        else:
            salidas = [(run([t, "-S", "INPUT"], 20), r'-A INPUT -s (\S+) -m comment --comment "?sentinel"? -j DROP$') for t in ("iptables", "ip6tables") if shutil.which(t)]
        puestos = set()
        for (rc, out), patron in salidas:
            if rc != 0:
                return None
            for linea in out.splitlines():
                m = re.match(patron, linea.strip())
                try:
                    if m:
                        puestos.add(ipaddress.ip_network(m.group(1), strict=False))
                except ValueError:
                    continue
        return puestos

    def resincronizar(self, be: str) -> list[str]:
        """Tras volver a una copia de las reglas: repone los bloqueos vigentes y quita los de Sentinel que la copia trajo y ya no están en la lista."""
        if not is_root() or be not in ("ufw", "iptables"):
            return []
        with self._exclusivo():
            puestos = self._puestos(be)
            if puestos is None:
                return ["No pude leer las reglas para reponer los bloqueos de Sentinel."]
            activos = {ipaddress.ip_network(ip, strict=False): ip for ip, b in self.bans.items() if b["until"] > now() and b.get("backend") == be}
            hecho = []
            for red in puestos - set(activos):
                ip = str(red.network_address) if red.num_addresses == 1 else str(red)
                if run(self._cmds(be, ip, 0)[1], 20)[0] == 0:
                    hecho.append(f"quitado el bloqueo de {ip}, que ya no estaba vigente")
            for red, ip in activos.items():
                if red not in puestos and not (be == "ufw" and self._ufw_regla(ip) != "") and run(self._cmds(be, ip, int(self.bans[ip]["until"] - now()))[0], 20)[0] == 0:
                    hecho.append(f"repuesto el bloqueo de {ip}")
            return hecho

    def _release(self, ip: str, be: str) -> bool:
        """Quita el bloqueo del cortafuegos. False: ahora no se pudo saber qué hay puesto y hay que volver a intentarlo."""
        if not is_root() or be in ("crowdsec", "firewalld", "none"):
            return True  # CrowdSec y firewalld caducan solos (--duration / --timeout)
        if be == "ufw":
            de = self._ufw_regla(ip)
            if de != "sentinel":          # ya no está, o ahora es una regla del usuario
                return de is not None or not shutil.which("ufw")
        _, undo = self._cmds(be, ip, 0)
        if undo:
            run(undo, 20)
        return True

    def expire(self) -> list[str]:
        with self._exclusivo():
            gone = []
            for ip, b in list(self.bans.items()):
                if b["until"] <= now():
                    if not self._release(ip, b.get("backend", "")):
                        continue                # sigue en la lista: se reintenta en la próxima vuelta
                    if self.intel:
                        self.intel.ban_released(ip, "caducó", expired=True)
                    gone.append(ip)
                    del self.bans[ip]
            if gone:
                self._guardar()
            return gone

    def unban(self, ip: str, by: str = "usuario") -> bool:
        with self._exclusivo():
            return self._unban(ip, by)

    def _unban(self, ip: str, by: str) -> bool:
        b = self.bans.pop(ip, None)
        if self.intel:
            self.intel.ban_released(ip, by)
        if is_root():
            for be in ("pf", "crowdsec", "firewalld", "ufw", "iptables"):
                if be == "crowdsec" and not shutil.which("cscli"):
                    continue
                if be == "ufw" and (not shutil.which("ufw") or self._ufw_regla(ip) != "sentinel"):
                    continue
                _, undo = self._cmds(be, ip, 0)
                if undo and shutil.which(undo[0]):
                    run(undo, 20)
        self._guardar()
        return b is not None
