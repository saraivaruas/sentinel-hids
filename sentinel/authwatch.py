"""Detección de ataques en vivo desde el journal (en macOS, el registro unificado): fuerza bruta (SSH, sudo), accesos sospechosos y escaneo de puertos (bloqueos del cortafuegos)."""
from __future__ import annotations

import collections
import json
import re
import subprocess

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
        self.fails: dict[str, collections.deque] = collections.defaultdict(collections.deque)
        self.ports: dict[str, dict[int, float]] = collections.defaultdict(dict)

    def _fail(self, ip: str, user: str, t: float, kind: str = "ssh_clave", detail: str = "") -> None:
        if self.intel and not self.allow.ip_protected(ip):        # la red local avisa, pero no genera expediente
            self.intel.attempt(ip, kind, user=user, port=22, proto="tcp", detail=detail)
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
        d = self.ports[ip]
        d[port] = t
        if self.intel and not self.allow.ip_protected(ip):
            self.intel.store.add_packets({(ip, "tcp", port, "SYN"): (t, t, 1, 0)}, []) if self.intel.store.get_ip(ip) else None
        for p, ts in list(d.items()):
            if t - ts > self.scan_win:
                del d[p]
        if len(d) >= self.scan_ports:
            self.alerter.emit("high", "auth", "escaneo_de_puertos", f"Escaneo de puertos desde {ip}: {len(d)} puertos distintos en {self.scan_win}s{self.allow.nota_proteccion(ip)}", key=f"auth:scan:{ip}:{int(t // 600)}", ip=ip, ports=sorted(d)[:30])
            if self.intel and not self.allow.ip_protected(ip):
                for pt in sorted(d)[:40]:
                    self.intel.attempt(ip, "escaneo_puertos", port=pt, proto="tcp", detail="bloqueado por el cortafuegos")
            if self.cfg.getboolean("auth", "ban_on_scan", fallback=True):
                self.banner.ban(ip, f"escaneo de {len(d)} puertos")
            d.clear()

    def follow(self, stop=lambda: False) -> None:
        """Lee el journal en vivo. Termina cuando `stop()` es verdadero o se cierra journalctl."""
        if plataforma.ES_MAC:
            self._follow_mac(stop)
            return
        cmd = ["journalctl", "-f", "-n", "0", "-o", "json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_TRANSPORT,_COMM,_UID,_EXE"]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        try:
            for ln in p.stdout:  # type: ignore[union-attr]
                if stop():
                    break
                try:
                    r = json.loads(ln)
                except ValueError:
                    continue
                msg, quien = r.get("MESSAGE"), origen(r)
                if quien and isinstance(msg, str):
                    self.handle(quien, msg, kernel=quien == "kernel")
        finally:
            p.terminate()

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
