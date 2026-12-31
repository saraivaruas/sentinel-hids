"""Detección de ataques en vivo desde el journal (en macOS, el registro unificado): fuerza bruta (SSH, sudo), accesos sospechosos y escaneo de puertos (bloqueos del cortafuegos)."""
from __future__ import annotations

import collections
import json
import re
import os
import subprocess
import time

from . import core, packets, plataforma

# El nombre de usuario lo escribe quien intenta entrar y admite espacios: por eso cada patrón va anclado al principio y al final,
# y la dirección es siempre la ÚLTIMA «from IP», la que añade sshd. Así «x from 8.8.8.8» no carga los fallos a otro.
FIN_SSH = r"(?: \[preauth\])?$"
RE_FAIL = re.compile(r"^Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(.*) from (\S+) port \d+ ssh2(?:: [\w-]+ \S+(?: ID .*)?)?" + FIN_SSH)
RE_INVALID = re.compile(r"^Invalid user (.*) from (\S+?)(?: port \d+)?" + FIN_SSH)
RE_ACCEPT = re.compile(r"^Accepted (\S+) for (.+?) from (\S+) port \d+ ssh2(?::.*)?$")
PROGRAMAS_SSH = ("sshd", "sshd-session", "sshd-auth")
PROGRAMAS_CLAVE = ("sudo", "su", "pkexec")
RE_PREAUTH = re.compile(r"(?:Connection closed by|Disconnected from|Connection reset by) (?:authenticating user \S+ |invalid user \S+ )?(\S+) port \d+ \[preauth\]")
RE_SUDO_FAIL = re.compile(r"(\S+)\s*: (\d+) incorrect password attempts?")
RE_SUDO_ROOT = re.compile(r"(\S+)\s*: .*USER=root ; COMMAND=(.*)")
RE_UFW = re.compile(r"\[UFW BLOCK\].*?SRC=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?")
RE_DST = re.compile(r"\bDST=(\S+)")
RE_MAC_DESTINO = re.compile(r"\bMAC=([0-9a-fA-F]{2})(?::[0-9a-fA-F]{2}){5}")      # el kernel anota MAC=destino:origen:tipo


def no_dirigido(msg: str) -> bool:
    """¿El paquete que bloqueó el cortafuegos iba a toda la red y no a este equipo? Por la IP de destino (255.255.255.255, multidifusión)
    o por la MAC de destino: con el bit de grupo encendido es difusión o multidifusión, incluida la difusión a la subred (x.x.x.255),
    que por la IP sola no se distingue sin conocer la máscara."""
    dst = RE_DST.search(msg)
    if dst and packets.no_dirigido(dst.group(1)):
        return True
    mac = RE_MAC_DESTINO.search(msg)
    return bool(mac) and int(mac.group(1), 16) & 1 == 1
RE_SU_FAIL = re.compile(r"FAILED SU \(to (\S+)\) (\S+) on")
RE_SU_FAIL_MAC = re.compile(r"BAD SU (\S+) to (\S+) on")

# Programas de macOS cuyos mensajes se leen. Van por ruta completa (protegida por el sistema) para que
# otro programa que se llame «sshd» no pueda inventar ataques y provocar bloqueos.
PROGRAMAS_MAC = {"/usr/libexec/sshd-session": "sshd", "/usr/sbin/sshd": "sshd", "/usr/bin/sudo": "sudo", "/usr/bin/su": "su"}
FILTRO_MAC = "processImagePath IN {" + ", ".join(f'"{p}"' for p in PROGRAMAS_MAC) + "}"


def mensaje_mac(linea: str) -> tuple[str, str] | None:
    """(programa, mensaje) de una línea de «log stream --style ndjson», o None si no interesa."""
    try:
        r = json.loads(linea)
        ruta, msg = r["processImagePath"], r["eventMessage"]
        ident = PROGRAMAS_MAC[ruta]
    except (ValueError, KeyError, TypeError):
        return None
    # Solo lo que escribe el propio programa, no las bibliotecas que carga (PAM, XPC…).
    if r.get("senderImagePath") != ruta or not isinstance(msg, str):
        return None
    return ident, msg


MAX_REPASO = 6 * 3600       # tras un apagado largo no se repasa más que las últimas horas del journal
CADA_GUARDAR = 5.0          # segundos entre escrituras del cursor


def ruta_cursor() -> str:
    return os.path.join(core.state_dir(), "journal.cursor")


def leer_estado() -> dict | None:
    """Lo guardado de la última entrada procesada: {"cursor": ..., "t": hora real o None}; None si no hay nada utilizable."""
    try:
        with open(ruta_cursor(), encoding="utf-8") as f:
            d = json.load(f)
        c, t = d.get("cursor"), d.get("t")
    except (OSError, ValueError, AttributeError):
        return None
    if not (isinstance(c, str) and 0 < len(c) <= 512 and c.isprintable() and not c.startswith("-")):
        return None
    return {"cursor": c, "t": float(t) if isinstance(t, (int, float)) and not isinstance(t, bool) else None}


def leer_cursor() -> str | None:
    e = leer_estado()
    return e["cursor"] if e else None


def guardar_cursor(c: str, t: float | None = None) -> None:
    try:
        core.atomic_write_json(ruta_cursor(), {"cursor": c, "t": t})
    except OSError:
        pass


def comando_journal(estado: dict | None, seguir: bool = True, ahora: float | None = None) -> list[str]:
    """La orden de journalctl. journalctl no admite --since junto a --after-cursor, así que va una sola de las dos:
    el cursor si su entrada es reciente; si es más vieja (o no se sabe), solo --since con el tope; sin nada guardado, desde ahora."""
    ahora = time.time() if ahora is None else ahora
    cmd = ["journalctl"] + (["-f"] if seguir else [])
    if estado and estado.get("t") is not None and 0 <= ahora - estado["t"] < MAX_REPASO:
        cmd.append(f"--after-cursor={estado['cursor']}")
    elif estado:
        cmd.append("--since=" + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ahora - MAX_REPASO)))
    else:
        cmd += ["-n", "0"]
    return cmd + ["-o", "json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_TRANSPORT,_COMM,_UID,_EXE"]      # __CURSOR y la hora siempre vienen


def borrar_cursor() -> None:
    try:
        os.unlink(ruta_cursor())
    except OSError:
        pass


def hora_entrada(r: dict) -> float | None:
    """La hora real de la entrada (microsegundos desde 1970), para que un repaso no junte en un instante intentos que estaban separados."""
    try:
        t = int(r["__REALTIME_TIMESTAMP"]) / 1e6
    except (KeyError, ValueError, TypeError):
        return None
    return t if t > 0 else None


def origen(r: dict) -> str:
    """De quién es de verdad una entrada del journal: «kernel», «sshd», «sudo», «su», «pkexec» o «» (no se tiene en cuenta).

    El texto y la etiqueta (SYSLOG_IDENTIFIER) los elige quien escribe: cualquiera puede fingir un fallo de SSH con `logger`.
    Los campos que empiezan por «_» los pone el propio journal. SSH provoca bloqueos, así que además tiene que venir de root."""
    if r.get("_TRANSPORT") == "kernel":
        return "kernel"
    programa = r.get("_COMM") or r.get("SYSLOG_IDENTIFIER")          # un proceso muy breve puede terminar antes de que el journal anote su nombre
    if programa in PROGRAMAS_SSH:
        return "sshd" if str(r.get("_UID")) == "0" else ""
    if programa in PROGRAMAS_CLAVE:                                  # sudo y su se anotan con el usuario que los llama; solo generan avisos
        exe = r.get("_EXE")
        return programa if not exe or str(exe).startswith(("/usr/", "/bin/", "/sbin/")) else ""
    return ""


class AuthWatch:
    def __init__(self, cfg, alerter: core.Alerter, allow: core.Allow, banner: core.Banner, intel=None):
        self.cfg, self.alerter, self.allow, self.banner, self.intel = cfg, alerter, allow, banner, intel
        self.thr = cfg.getint("auth", "fail_threshold", fallback=5)
        self.win = cfg.getint("auth", "fail_window", fallback=600)
        self.scan_ports = cfg.getint("auth", "scan_ports", fallback=12)
        self.scan_win = cfg.getint("auth", "scan_window", fallback=60)
        # escaneo lento: el mismo escáner, pero probando un puerto cada tanto para quedar bajo el umbral de arriba (12 en 60 s); con una
        # ventana de horas en vez de segundos, tarde o temprano se nota igual. 0 puertos o hasta 0 horas lo desactiva.
        self.scan_ports_lento = cfg.getint("auth", "scan_ports_lento", fallback=20)
        self.scan_win_lento = cfg.getfloat("auth", "scan_horas_lento", fallback=24) * 3600
        self.fails: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self.ports: dict[str, dict[int, float]] = collections.defaultdict(dict)
        self.ports_lento: dict[str, dict[int, float]] = collections.defaultdict(dict)
        self.max_ips = max(100, cfg.getint("auth", "max_ips", fallback=20000))      # direcciones que se recuerdan a la vez; pasado esto se olvidan las más viejas
        self._purga_t = 0.0

    def _purga(self, t: float) -> None:
        """Cada minuto olvida las direcciones cuya ventana ya venció (y, si hay más de `max_ips`, las más viejas): sin esto cada IP que pasa se queda en memoria."""
        if t - self._purga_t < 60 and max(len(self.fails), len(self.ports), len(self.ports_lento)) <= self.max_ips:
            return
        self._purga_t = t
        packets.podar(self.fails, lambda k, q: not q or t - q[-1] > self.win, lambda q: q[-1] if q else 0, self.max_ips)
        packets.podar(self.ports, lambda k, d: not d or t - max(d.values()) > self.scan_win, lambda d: max(d.values()) if d else 0, self.max_ips)
        if self.scan_win_lento > 0:
            packets.podar(self.ports_lento, lambda k, d: not d or t - max(d.values()) > self.scan_win_lento, lambda d: max(d.values()) if d else 0, self.max_ips)

    def _fail(self, ip: str, user: str, t: float, kind: str = "ssh_clave", detail: str = "") -> None:
        if self.intel and not self.allow.ip_protected(ip):        # la red local avisa, pero no genera expediente
            self.intel.attempt(ip, kind, user=user, port=22, proto="tcp", detail=detail)
        self._purga(t)
        q = self.fails[ip]
        q.append(t)
        while q and t - q[0] > self.win:
            q.popleft()
        if len(q) >= self.thr:
            self.alerter.emit("high", "auth", "fuerza_bruta", f"{len(q)} intentos fallidos de acceso desde {ip} en {self.win // 60} min (último usuario probado: {user}){self.allow.nota_proteccion(ip)}", key=f"auth:brute:{ip}:{int(t // self.win)}", ip=ip)
            if self.cfg.getboolean("auth", "ban_on_failures", fallback=True):
                self.banner.ban(ip, f"fuerza bruta ({len(q)} intentos)")

    def handle(self, ident: str, msg: str, t: float | None = None, kernel: bool = False) -> None:
        """Procesa una línea del journal (se puede probar con texto de ejemplo)."""
        t = t if t is not None else core.now()
        if kernel:                      # solo el kernel anota bloqueos del cortafuegos: ese texto en otra entrada no significa nada
            m = RE_UFW.search(msg)
            if m and m.group(3) and not no_dirigido(msg):      # los anuncios por difusión de la red local no son un escaneo contra este equipo
                self._portscan(m.group(1), int(m.group(3)), t)
            return
        ssh = ident in PROGRAMAS_SSH
        m = (RE_FAIL.match(msg) or RE_INVALID.match(msg)) if ssh else None
        if m and "-CERT " in msg and msg.count(" from ") > 1:
            return                      # un certificado trae texto libre detrás: no se puede saber cuál es la dirección real
        if m:
            user, ip = m.group(1), m.group(2)
            kind = "ssh_usuario_invalido" if ("invalid user" in msg.lower() or RE_INVALID.search(msg)) else "ssh_llave" if "publickey" in msg else "ssh_clave"
            self._fail(ip, user, t, kind, msg[:120])
            return
        m = RE_ACCEPT.match(msg) if ssh else None
        if m:
            meth, user, ip = m.groups()
            recent = [x for x in self.fails.get(ip, ()) if t - x <= self.win]
            if recent and len(recent) >= 3:
                self.alerter.emit("critical", "auth", "acceso_tras_ataque", f"Acceso exitoso de «{user}» desde {ip} después de {len(recent)} intentos fallidos: posible cuenta comprometida", key=f"auth:cred:{ip}:{user}", ip=ip, user=user)
            elif user == "root" and not self.allow.ip_protected(ip):
                self.alerter.emit("high", "auth", "root_remoto", f"Ingreso remoto como root desde {ip} ({meth})", key=f"auth:root:{ip}", ip=ip)
            elif not self.allow.ip_protected(ip):
                self.alerter.emit("low", "auth", "acceso_externo", f"Ingreso de «{user}» desde una IP pública: {ip} ({meth})", key=f"auth:ext:{user}:{ip}", ip=ip)
            return
        m = RE_SUDO_FAIL.search(msg)
        if m and ident in PROGRAMAS_CLAVE:
            self.alerter.emit("medium", "auth", "sudo_fallido", f"«{m.group(1)}» falló {m.group(2)} veces la clave de sudo", key=f"auth:sudo:{m.group(1)}:{int(t // 3600)}")
            return
        m = RE_SU_FAIL.search(msg)
        if m and ident == "su":
            self._su_fallido(m.group(1), m.group(2), t)
            return
        m = RE_SU_FAIL_MAC.search(msg)
        if m and ident == "su":
            self._su_fallido(m.group(2), m.group(1), t)

    def _su_fallido(self, destino: str, origen: str, t: float) -> None:
        self.alerter.emit("medium", "auth", "su_fallido", f"Intento fallido de «su» hacia {destino} por {origen}", key=f"auth:su:{origen}:{int(t // 3600)}")

    def _portscan(self, ip: str, port: int, t: float) -> None:
        self._purga(t)
        d = self.ports[ip]
        d[port] = t
        if self.intel and not self.allow.sin_expediente(ip, "escaneo_puertos"):
            self.intel.store.add_packets({(ip, "tcp", port, "SYN"): (t, t, 1, 0)}, []) if self.intel.store.get_ip(ip) else None
        for p, ts in list(d.items()):
            if t - ts > self.scan_win:
                del d[p]
        if len(d) >= self.scan_ports:
            bloquea = self.cfg.getboolean("auth", "ban_on_scan", fallback=True)
            claro = "escaneo_puertos" in self.allow.CLAROS          # falso: el origen de un escaneo se puede falsificar
            self.alerter.emit("high", "auth", "escaneo_de_puertos", f"Escaneo de puertos desde {ip}: {len(d)} puertos distintos en {self.scan_win}s{self.allow.nota_proteccion(ip, claro=claro and bloquea)}", key=f"auth:scan:{ip}:{int(t // 600)}", ip=ip, ports=sorted(d)[:30])
            if self.intel and not self.allow.sin_expediente(ip, "escaneo_puertos"):          # también la red local queda en el expediente (sin bloquearse)
                for pt in sorted(d)[:40]:
                    self.intel.attempt(ip, "escaneo_puertos", port=pt, proto="tcp", detail="bloqueado por el cortafuegos")
            if bloquea:
                self.banner.ban(ip, f"escaneo de {len(d)} puertos", claro=claro)
            d.clear()
        self._portscan_lento(ip, port, t)

    def _portscan_lento(self, ip: str, port: int, t: float) -> None:
        """Mismo chequeo que `_portscan`, pero con la ventana larga de `scan_win_lento`: para notar a quien prueba un puerto nuevo cada tanto,
        a propósito, para quedar bajo el umbral del escaneo rápido."""
        if self.scan_win_lento <= 0 or self.scan_ports_lento <= 0:
            return
        d = self.ports_lento[ip]
        d[port] = t
        for p, ts in list(d.items()):
            if t - ts > self.scan_win_lento:
                del d[p]
        if len(d) < self.scan_ports_lento:
            return
        bloquea = self.cfg.getboolean("auth", "ban_on_scan", fallback=True)
        claro = "escaneo_puertos_lento" in self.allow.CLAROS          # falso: el origen de un escaneo se puede falsificar
        horas = self.scan_win_lento / 3600
        self.alerter.emit("high", "auth", "escaneo_lento",
                           f"Escaneo lento desde {ip}: {len(d)} puertos distintos en {horas:.0f} h (uno cada tanto, para no cruzar el umbral del escaneo rápido)"
                           f"{self.allow.nota_proteccion(ip, claro=claro and bloquea)}", key=f"auth:scanlento:{ip}:{int(t // 86400)}", ip=ip, ports=sorted(d)[:30])
        if self.intel and not self.allow.sin_expediente(ip, "escaneo_puertos_lento"):
            for pt in sorted(d)[:40]:
                self.intel.attempt(ip, "escaneo_puertos_lento", port=pt, proto="tcp", detail="escaneo lento, bloqueado por el cortafuegos")
        if bloquea:
            self.banner.ban(ip, f"escaneo lento de {len(d)} puertos en {horas:.0f} h", claro=claro)
        d.clear()

    def follow(self, stop=lambda: False) -> None:
        """Lee el journal en vivo. Termina cuando `stop()` es verdadero o se cierra journalctl."""
        if plataforma.ES_MAC:
            self._follow_mac(stop)
            return
        estado = leer_estado()
        for _ in range(2):
            if self._journal(stop, estado):
                return
            borrar_cursor()             # journalctl rechazó el cursor (no vale o el journal rotó): se sigue desde ahora, una sola vez
            estado = None

    def _journal(self, stop, estado: dict | None) -> bool:
        """Una ejecución de `journalctl -f`. Devuelve False solo si rechazó el cursor sin dar ninguna línea (hay que reintentar sin él)."""
        cmd = comando_journal(estado)
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        leidas, ultimo, ultima_t, guardado = 0, None, None, 0.0
        try:
            for ln in p.stdout:  # type: ignore[union-attr]
                if stop():
                    break
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(r, dict):
                    continue
                leidas += 1
                msg, quien = r.get("MESSAGE"), origen(r)
                if quien and isinstance(msg, str):
                    self.handle(quien, msg, hora_entrada(r), kernel=quien == "kernel")
                c = r.get("__CURSOR")
                if isinstance(c, str) and c:
                    ultimo, ultima_t = c, hora_entrada(r)
                    if time.monotonic() - guardado >= CADA_GUARDAR:
                        guardado = time.monotonic()
                        guardar_cursor(ultimo, ultima_t)
        finally:
            if ultimo:
                guardar_cursor(ultimo, ultima_t)
            p.terminate()
        if estado and not leidas and not stop():
            try:
                rc = p.wait(timeout=5)
            except Exception:
                return True
            return not (isinstance(rc, int) and rc != 0)
        return True

    def _follow_mac(self, stop) -> None:
        """Lo mismo en macOS, desde el registro unificado. SSH anota los accesos con nivel «info»."""
        cmd = ["log", "stream", "--style", "ndjson", "--level", "info", "--predicate", FILTRO_MAC]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        try:
            for ln in p.stdout:  # type: ignore[union-attr]
                if stop():
                    break
                m = mensaje_mac(ln)
                if m:
                    self.handle(*m)
        finally:
            p.terminate()
