"""Captura y análisis de paquetes de red (solo lectura, sin tcpdump ni librerías): detecta escaneos de puertos, escaneos sigilosos, inundaciones y pings masivos.

Solo mira lo «no solicitado» (intentos de conexión, paquetes raros, pings); el tráfico normal de tus conexiones se ignora al instante. No guarda el contenido
de los paquetes, solo quién los mandó, a qué puerta, de qué clase y cuántos. Necesita root (socket AF_PACKET en Linux, BPF en macOS)."""
from __future__ import annotations

import collections
import ipaddress
import json
import os
import socket
import struct
import threading
import time

from . import bpf, core, explain, plataforma

FLAGS = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"))
ETH_P_ALL = 0x0003


def podar(tabla: dict, vencida, ultimo, tope: int) -> int:
    """Libera memoria de una tabla «por IP»: quita lo que ya venció (vencida(clave, valor)) y, si aún pasa de `tope` entradas, lo más viejo
    (ultimo(valor) = cuándo se vio por última vez) hasta dejar el 90 %. Devuelve cuántas quitó. Sin esto, cada IP que pasa se queda en memoria para siempre."""
    antes = len(tabla)
    for k in [k for k, v in tabla.items() if vencida(k, v)]:
        del tabla[k]
    if len(tabla) > tope:
        for k in sorted(tabla, key=lambda k: ultimo(tabla[k]))[:len(tabla) - tope * 9 // 10]:
            del tabla[k]
    return antes - len(tabla)


def flag_str(b: int) -> str:
    names = [n for m, n in FLAGS if b & m]
    return "+".join(names) if names else "NULL"


MAX_BLOQUEOS_RED = 16       # direcciones que se bloquean como máximo por aviso de una /64
MAX_EXPEDIENTES = 16        # y expedientes que se abren como máximo: un atacante con una /64 entera podría inundar la base
PASOS_EXTENSION = 8          # tope de cabeceras de extensión IPv6 que se recorren: un paquete armado a propósito no nos deja en un bucle
FRAGMENTO_PEQUENO = 64       # un fragmento que no es el último y lleva tan pocos bytes solo se ve en herramientas de evasión (nmap -f); los legítimos pesan cientos


def _cadena_ipv6(data: bytes, pos: int, nxt: int) -> tuple[int, int, int, bool] | None:
    """Recorre las cabeceras de extensión de IPv6 hasta la del transporte. Devuelve (posición, protocolo, desplazamiento del fragmento, más fragmentos)
    o None si la cadena es rara, está cortada o pasa del tope."""
    frag, mf = 0, False
    for _ in range(PASOS_EXTENSION):
        if nxt in (0, 43, 60):                                  # salto a salto, enrutamiento, opciones de destino: el largo va en unidades de 8 bytes
            largo = (data[pos + 1] + 1) * 8
        elif nxt == 44:                                         # fragmento: siempre 8 bytes
            campo = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            frag, mf, largo = campo >> 3, bool(campo & 1), 8
        elif nxt == 51:                                         # AH: el largo va en unidades de 4 bytes, sin contar las 2 primeras
            largo = (data[pos + 1] + 2) * 4
        else:
            return pos, nxt, frag, mf
        nxt = data[pos]
        pos += largo
        if pos >= len(data) and nxt in (0, 43, 44, 51, 60):
            return None
    return None


def parse_frame(data: bytes, hatype: int = 1) -> dict | None:
    """Trama -> {src, dst, proto, sport, dport, flags, size, ver}. None si no es IP o está truncada.
    Un fragmento da proto «frag» (o el del transporte si es el primero y trae los puertos) y flags «FRAG» o «FRAG-PEQ» (no es el último y es diminuto)."""
    try:
        off = 0
        if hatype in (1, 772):                                              # Ethernet (772 = interfaz local, también trae cabecera Ethernet)
            et = struct.unpack(">H", data[12:14])[0]
            off = 14
            if et == 0x8100:
                et = struct.unpack(">H", data[16:18])[0]; off = 18
            if et not in (0x0800, 0x86DD):
                return None
        ver = data[off] >> 4
        if len(data) < off + (20 if ver == 4 else 40):
            return None
        if ver == 4:
            ihl = (data[off] & 0x0F) * 4
            if ihl < 20:
                return None
            total = struct.unpack(">H", data[off + 2:off + 4])[0]
            campo = struct.unpack(">H", data[off + 6:off + 8])[0]
            frag, mf = campo & 0x1FFF, bool(campo & 0x2000)
            nxt = data[off + 9]
            src, dst = socket.inet_ntop(socket.AF_INET, data[off + 12:off + 16]), socket.inet_ntop(socket.AF_INET, data[off + 16:off + 20])
            l4 = off + ihl; size = total
        elif ver == 6:
            src, dst = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24]), socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
            size = struct.unpack(">H", data[off + 4:off + 6])[0] + 40
            cadena = _cadena_ipv6(data, off + 40, data[off + 6])
            if cadena is None:
                return None
            l4, nxt, frag, mf = cadena
        else:
            return None
        p = {"src": src, "dst": dst, "size": size, "ver": ver, "sport": None, "dport": None, "flags": None}
        if frag or mf:                                    # fragmento: solo el primero trae (parte de) la cabecera del transporte
            p["proto"] = "frag"
            if frag == 0 and nxt in (6, 17) and len(data) >= l4 + 4:
                p["proto"] = "tcp" if nxt == 6 else "udp"; p["sport"], p["dport"] = struct.unpack(">HH", data[l4:l4 + 4])
            p["flags"] = "FRAG-PEQ" if mf and size - (l4 - off) <= FRAGMENTO_PEQUENO else "FRAG"
            return p
        if nxt == 6 and len(data) >= l4 + 14:
            p["proto"] = "tcp"; p["sport"], p["dport"] = struct.unpack(">HH", data[l4:l4 + 4]); p["flags"] = flag_str(data[l4 + 13] & 0x3F)
        elif nxt == 17 and len(data) >= l4 + 8:
            p["proto"] = "udp"; p["sport"], p["dport"] = struct.unpack(">HH", data[l4:l4 + 4])
        elif nxt in (1, 58) and len(data) > l4:
            p["proto"] = "icmp"; p["flags"] = {8: "ECHO", 128: "ECHO", 0: "ECHO-REPLY", 129: "ECHO-REPLY"}.get(data[l4], f"TIPO{data[l4]}")
        else:
            return None
        return p
    except (IndexError, struct.error, ValueError, OSError):
        return None


def interesting(p: dict) -> str | None:
    """¿Es un paquete «no solicitado» que vale la pena mirar? Devuelve su nombre sencillo, o None si es tráfico normal."""
    if (p.get("flags") or "").startswith("FRAG"):
        return "fragmento" if p["flags"] == "FRAG-PEQ" else None          # los fragmentos normales (respuestas grandes) no cuentan; los diminutos sí
    if p["proto"] == "tcp":
        f = set(p["flags"].split("+"))
        if "ACK" in f and "SYN" not in f:
            return None                          # parte de una conversación ya abierta
        if "RST" in f and f != {"RST"}:
            return None
        return None if f == {"RST"} else explain.clasificar_paquete("tcp", p["flags"], p["dport"])
    if p["proto"] == "icmp":
        return "ping" if p["flags"] == "ECHO" else None
    if p["proto"] == "udp":
        if (p["dport"] or 0) in bound_udp_ports():
            return None                          # llega a un puerto en que este equipo tiene un programa: es una respuesta, no un escaneo
        return "udp" if (p["sport"] or 0) >= 1024 and (p["dport"] or 0) > 0 else None     # sport bajo = respuesta de un servidor (DNS, QUIC…)
    return None


_bound: dict = {"t": 0.0, "ports": set()}


def bound_udp_ports(ttl: float = 5.0) -> set:
    """Puertos UDP en que este equipo tiene un programa (Chrome, Meet, syncthing…). Un paquete hacia ellos responde a algo que el equipo inició;
    un escaneo real golpea puertos donde no hay nada, y esos siguen contando."""
    t = time.time()
    if plataforma.ES_MAC:
        if t - _bound["t"] > max(ttl, 20.0):          # lsof es más caro que leer /proc
            rc, out = core.run(["lsof", "-nP", "-iUDP", "-Fn"], 20)
            puertos = (ln[1:].split("->")[0].rsplit(":", 1)[-1] for ln in out.splitlines() if ln.startswith("n"))
            _bound.update(t=t, ports={int(x) for x in puertos if x.isdigit()})
        return _bound["ports"]
    if t - _bound["t"] > ttl:
        ports = set()
        for f in ("/proc/net/udp", "/proc/net/udp6"):
            try:
                for ln in open(f, encoding="utf-8").read().splitlines()[1:]:
                    ports.add(int(ln.split()[1].rsplit(":", 1)[1], 16))
            except (OSError, ValueError, IndexError):
                pass
        _bound.update(t=t, ports=ports)
    return _bound["ports"]


def no_dirigido(dst: str | None) -> bool:
    """¿El paquete va a una dirección de difusión o multidifusión? No se dirige a este equipo, así que no puede ser un escaneo contra él."""
    if not dst:
        return False
    if dst == "255.255.255.255":
        return True
    try:
        return ipaddress.ip_address(dst.split("%")[0]).is_multicast
    except ValueError:
        return False


class Detector:
    """Cuenta, por IP de origen y en ventanas de tiempo, qué paquetes manda y decide si es un escaneo o un ataque."""

    def __init__(self, cfg):
        g = lambda k, d: cfg.getint("packets", k, fallback=d)
        self.scan_ports, self.window = g("syn_scan_ports", 15), g("window", 60)
        self.stealth, self.flood_syn, self.flood_ping, self.udp_ports = g("stealth_count", 3), g("flood_syn", 300), g("flood_ping", 100), g("udp_scan_ports", 20)
        self.cool, self.frag_count = g("cooldown", 600), g("fragment_count", 20)
        self.src: dict[str, collections.deque] = {}
        self.redes: dict[str, collections.deque] = {}      # las mismas cuentas, pero por /64 de IPv6
        self.done: dict[tuple, float] = {}
        self.tope = max(100, g("max_sources", 20000))          # orígenes (o /64) distintos que se recuerdan a la vez; pasado esto se olvidan los más viejos
        self._limpio = 0.0

    @staticmethod
    def red64(ip: str) -> str | None:
        """La /64 de una dirección IPv6 (que es lo que un atacante controla de verdad: cambia de dirección en cada paquete), o None si es IPv4."""
        try:
            a = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return None
        return str(ipaddress.ip_network((a, 64), strict=False)) if a.version == 6 else None

    def feed(self, ip: str, kind: str, p: dict, t: float) -> list[dict]:
        """Anota el paquete y devuelve lo que se detecte. En IPv6 también se suma por /64: así un escaneo que usa una dirección distinta
        en cada paquete no se reparte entre miles de contadores. Los avisos de una /64 traen «red» (la /64) e «ips» (las direcciones vistas)."""
        fila = (t, kind, p.get("dport"), p["proto"], p.get("flags") or "", p["size"])
        found = self._grupo(self.src, ip, fila, t)
        red = self.red64(ip)
        if red:
            found += self._grupo(self.redes, red, fila + (ip,), t, red)
        self._limpiar(t)
        return found

    def _limpiar(self, t: float) -> None:
        """Cada minuto olvida a los orígenes cuya ventana ya venció; y si hay más de `max_sources`, a los más viejos."""
        if t - self._limpio < 60 and len(self.src) <= self.tope and len(self.redes) <= self.tope:
            return
        self._limpio = t
        for tabla in (self.src, self.redes):
            podar(tabla, lambda k, q: not q or t - q[-1][0] > self.window, lambda q: q[-1][0] if q else 0, self.tope)
        podar(self.done, lambda k, ts: t - ts > self.cool, lambda ts: ts, self.tope * 2)

    def _grupo(self, tabla: dict, clave: str, fila: tuple, t: float, red: str | None = None) -> list[dict]:
        q = tabla.setdefault(clave, collections.deque(maxlen=2000))
        q.append(fila)
        while q and t - q[0][0] > self.window:
            q.popleft()
        found = []
        recent = [x for x in q if x[0] > t - 10]
        ips = sorted({x[6] for x in q}) if red else []
        def fire(k: str, n: int, detail: str):
            if red:
                if len(ips) < 2 or any(t - self.done.get((i, k), 0) <= self.cool for i in ips):
                    return          # con una sola dirección ya la cubre su propio contador; y si alguna ya avisó, no se repite
                detail = f"{detail}; repartido en {len(ips)} direcciones de la red {red}"
            if t - self.done.get((clave, k), 0) > self.cool:
                self.done[(clave, k)] = t
                found.append({"kind": k, "n": n, "detail": detail, "packets": [x[:6] + ((x[6],) if red else ()) for x in q], "red": red, "ips": ips})
        tc = [x for x in q if x[1] == "toc_toc"]
        ports = {x[2] for x in tc} | {x[2] for x in q if x[1] == "fragmento" and x[3] == "tcp" and x[2]}      # el primer fragmento de un escaneo con nmap -f trae los puertos pero no las banderas
        if len(ports) >= self.scan_ports:
            fire("escaneo_syn", len(ports), f"{len(tc)} intentos de conexión a {len(ports)} puertos distintos en {self.window}s")
        st = [x for x in q if x[1] in ("null", "fin", "xmas")]
        if len(st) >= self.stealth:
            fire("escaneo_sigiloso", len(st), f"{len(st)} paquetes sigilosos ({', '.join(sorted({x[1] for x in st}))}) hacia {len({x[2] for x in st})} puertos")
        frag = [x for x in q if x[1] == "fragmento"]
        if len(frag) >= self.frag_count:
            fire("fragmentacion", len(frag), f"{len(frag)} fragmentos diminutos en {self.window}s (trozos tan pequeños solo sirven para esquivar el cortafuegos)")
        if sum(1 for x in recent if x[1] == "toc_toc") >= self.flood_syn:
            fire("inundacion_syn", sum(1 for x in recent if x[1] == "toc_toc"), f"más de {self.flood_syn} intentos de conexión en 10 segundos")
        if sum(1 for x in recent if x[1] == "ping") >= self.flood_ping:
            fire("ping_masivo", sum(1 for x in recent if x[1] == "ping"), f"más de {self.flood_ping} pings en 10 segundos")
        udp = {x[2] for x in q if x[1] == "udp"}
        if len(udp) >= self.udp_ports:
            fire("escaneo_udp", len(udp), f"mensajes UDP a {len(udp)} puertos distintos en {self.window}s")
        return found


class PacketWatcher:
    def __init__(self, cfg, alerter, allow, banner, intel):
        self.cfg, self.alerter, self.allow, self.banner, self.intel = cfg, alerter, allow, banner, intel
        self.det = Detector(cfg)
        self.known: set[str] = set()
        self.known_at = 0.0
        self.pending: dict = {}
        self.recent: list[dict] = []
        self.stats = {"vistos": 0, "interesantes": 0, "muestreados": 0, "detectados": 0, "ultima_deteccion": None, "desde": core.iso(), "activo": False, "motivo": ""}
        self.max_pps = cfg.getint("packets", "max_pps", fallback=30000)
        self._sec, self._cnt = 0, 0
        self.local = self._local_addrs()

    @staticmethod
    def _local_addrs() -> set[str]:
        import re
        if plataforma.ES_MAC:
            rc, out = core.run(["ifconfig", "-a"], 5)
            return set(re.findall(r"^\s+inet6? ([0-9a-fA-F:.]+)", out, re.M)) if rc == 0 else set()
        rc, out = core.run(["ip", "-o", "addr"], 5)
        return set(re.findall(r"inet6? ([0-9a-fA-F:.]+)/", out)) if rc == 0 else set()

    def refresh_known(self) -> None:
        if core.now() - self.known_at < 30:
            return
        self.known_at = core.now()
        try:
            self.known = {r["ip"] for r in self.intel.store.list_ips(2000)}
        except Exception:
            pass

    def handle(self, p: dict, t: float | None = None) -> list[dict]:
        t = t or core.now()
        self.stats["vistos"] += 1
        ip = p["src"]
        if ip in self.local:
            return []        # paquetes del propio equipo (incluido loopback): sus conexiones y las de sus servicios no son un ataque
        if self.allow.ip_protected(ip) and (no_dirigido(p.get("dst")) or (self.local and p.get("dst") not in self.local)):
            # de la red local solo cuenta lo que va a este equipo: no los anuncios por difusión (mDNS, SSDP, NetBIOS a x.x.x.255...)
            # ni lo que solo pasa por aquí, como las conexiones de salida de los contenedores (Docker) o las máquinas virtuales
            return []
        kind = interesting(p)
        if kind is None:
            return []
        self.stats["interesantes"] += 1
        label = explain.PAQUETES[kind]["nombre"]
        if ip in self.known:                       # a los ya conocidos se les anota todo
            k = (ip, p["proto"], p.get("dport") or 0, p.get("flags") or "")
            a = self.pending.get(k)
            if a:
                a[1], a[2], a[3] = t, a[2] + 1, a[3] + p["size"]
            else:
                self.pending[k] = [t, t, 1, p["size"]]
            self.recent.append({"ts": t, "ip": ip, "proto": p["proto"], "sport": p.get("sport"), "dport": p.get("dport"), "flags": p.get("flags"), "size": p["size"], "label": label})
        found = self.det.feed(ip, kind, p, t)
        for f in found:
            self._report(ip, f, t)
        return found

    def _report(self, ip: str, f: dict, t: float) -> None:
        self.stats["detectados"] += 1
        self.stats["ultima_deteccion"] = core.iso(t)
        info = explain.TIPOS[f["kind"]]
        red, ips = f.get("red"), f.get("ips") or [ip]
        quien = f"la red {red} ({len(ips)} direcciones, p. ej. {', '.join(ips[:3])})" if red else ip
        where = self.intel.geo_text(ip)
        claro = f["kind"] in self.allow.CLAROS          # ping_masivo no: explorar una red no es atacar un puerto
        bloquea = self.cfg.getboolean("packets", "ban", fallback=True)
        nuevas = [i for i in ips if not self.allow.sin_expediente(i, f["kind"])]
        if nuevas:          # la red local avisa, pero no genera expediente ni se recuerda en la captura; una IP de tu lista sí, si el ataque es claro
            for i in nuevas[:MAX_EXPEDIENTES]:
                self.intel.attempt(i, f["kind"], n=f["n"], proto="tcp" if f["kind"] != "escaneo_udp" else "udp", detail=f["detail"])
            agg: dict = {}
            for fila in f["packets"]:
                tt, kind, dport, proto, flags, size = fila[:6]
                if red and fila[6] not in nuevas[:MAX_EXPEDIENTES]:
                    continue
                k = (fila[6] if red else ip, proto, dport or 0, flags)
                a = agg.setdefault(k, [tt, tt, 0, 0])
                a[1] = tt; a[2] += 1; a[3] += size
            try:
                self.intel.store.add_packets(agg, [])
            except Exception:
                pass
            self.known.update(nuevas[:MAX_EXPEDIENTES])
        self.alerter.emit("high" if info["nivel"] == "alto" else "medium", "packets", f["kind"], f"{info['nombre']} desde {quien}{f' ({where})' if where else ''}: {f['detail']}{self.allow.nota_proteccion(ip, claro=claro and bloquea)}", key=f"pkt:{f['kind']}:{red or ip}:{int(t // 600)}", ip=ip, **({"red": red} if red else {}))
        if bloquea:
            # El bloqueo es por dirección (el motor no acepta redes enteras: una /64 bloquearía de más y los motores no lo garantizan igual).
            # Se bloquean las direcciones vistas; el atacante puede estrenar otras, pero así no se queda con ninguna de las que ya usó.
            for i in (ips[:MAX_BLOQUEOS_RED] if red else [ip]):
                self.banner.ban(i, f"{info['nombre'].lower()} ({f['detail']})", claro=claro)

    def guardar_estado(self) -> None:
        """Estado de la captura para el panel y «sentinel packets». Se escribe siempre (antes solo cuando había algo sospechoso que guardar, y en una red tranquila
        el archivo quedaba viejo: el panel decía «captura apagada» con la captura funcionando)."""
        try:
            core.atomic_write_json(os.path.join(core.state_dir(), "packets_stats.json"), dict(self.stats, ts=core.now()), 0o644)
        except OSError:
            pass

    def flush(self) -> None:
        self.guardar_estado()
        if not self.pending and not self.recent:
            return
        agg, rec, self.pending, self.recent = self.pending, self.recent[-500:], {}, []
        try:
            self.intel.store.add_packets({k: tuple(v) for k, v in agg.items()}, rec)
        except Exception:
            pass

    def _no_disponible(self, e: Exception) -> None:
        self.alerter.emit("low", "packets", "no_disponible", f"Captura de paquetes no disponible ({type(e).__name__}): se usan los registros del cortafuegos", key="pkt:nodisp")
        self.stats.update(activo=False, motivo=type(e).__name__)
        self.guardar_estado()

    def _trama(self, data: bytes, tipo: int, t: float) -> None:
        sec = int(t)
        if sec != self._sec:
            self._sec, self._cnt = sec, 0
        self._cnt += 1
        if self._cnt > self.max_pps and self._cnt % 8:           # sobrecarga: se mira 1 de cada 8
            self.stats["muestreados"] += 1
            return
        p = parse_frame(data, tipo)
        if p:
            self.refresh_known()
            self.handle(p, t)

    def run(self, stop=lambda: False):
        """Bucle de captura. Devuelve False si no hay permiso o la captura no está disponible y «cambio» si hay que arrancarla en otra interfaz."""
        if plataforma.ES_MAC:
            return self._run_mac(stop)
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
        except (AttributeError, PermissionError, OSError) as e:
            self._no_disponible(e)
            return False
        s.settimeout(1.0)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        except OSError:
            pass
        iface = self.cfg.get("packets", "interface", fallback="")
        if iface:
            s.bind((iface, 0))
        self.stats.update(activo=True, motivo="")
        self.guardar_estado()
        last = 0.0
        while not stop():
            try:
                data, addr = s.recvfrom(256)
            except socket.timeout:
                data = None
            except OSError:
                break
            t = time.time()
            if data is not None and addr[2] != 4:                      # 4 = paquete saliente
                self._trama(data, addr[3], t)
            if t - last > 5:
                last = t
                self.flush()
        self.stats["activo"] = False
        self.guardar_estado()
        s.close()

    # ---------- macOS
    @staticmethod
    def interfaz_mac() -> str:
        """La interfaz por la que sale el equipo a la red (Wi-Fi o cable)."""
        for ln in core.run(["route", "-n", "get", "default"], 5)[1].splitlines():
            campo, _, valor = ln.strip().partition(": ")
            if campo == "interface":
                return valor.strip()
        return "en0"

    def _run_mac(self, stop):
        fija = self.cfg.get("packets", "interface", fallback="")
        iface = fija or self.interfaz_mac()
        try:
            captura = bpf.Captura(iface)
        except (ImportError, OSError) as e:
            self._no_disponible(e)
            return False
        self.stats.update(activo=True, motivo="")
        self.guardar_estado()
        last = revisada = time.time()
        try:
            while not stop():
                for data, tipo in captura.leer(1.0):
                    self._trama(data, tipo, time.time())
                t = time.time()
                if t - last > 5:
                    last = t
                    self.flush()
                if t - revisada > 60:
                    revisada = t
                    self.local = self._local_addrs()          # cambiar de red cambia las direcciones propias
                    if not fija and self.interfaz_mac() != iface:
                        return "cambio"                       # cambió la salida a la red: el monitor vuelve a arrancar la captura
        except OSError as e:
            self._no_disponible(e)
            return False
        finally:
            captura.cerrar()
        self.stats["activo"] = False
        self.guardar_estado()

