"""Cortafuegos ufw: lee las reglas numeradas, abre y cierra puertos. Lo usa el módulo firewall; Sentinel (detección) no lo conoce."""
from __future__ import annotations

import os
import re
import shutil

from .. import core

NAME = "ufw"
ACTIVO = re.compile(r"^(status|estado):\s*(active|activo)$", re.I)          # inglés y español; «inactive»/«inactivo» no encajan
RULE = re.compile(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))?\s+(.+?)(?:\s+#\s*(.*))?\s*$")


def available() -> bool:
    return bool(shutil.which("ufw"))


def active() -> bool:
    """Solo la primera línea y exacta: «Status: inactive» contiene «active» y no por eso está encendido."""
    rc, out = core.run(["ufw", "status"])
    return rc == 0 and bool(ACTIVO.match(out.strip().split("\n")[0].strip()))


PUERTOS = re.compile(r"^([\d,:]+)(?:/(tcp|udp))?$")


def _expandir(spec: str) -> set[int]:
    """«22», «80,443» o «6000:6007» como conjunto de puertos."""
    out: set[int] = set()
    for parte in spec.split(","):
        a, _, b = parte.partition(":")
        if a.isdigit() and (not b or b.isdigit()):
            out.update(range(int(a), min(int(b or a), 65535) + 1))
    return out


def parse_rules(text: str) -> list[dict]:
    """Interpreta «ufw status numbered»."""
    out = []
    for line in text.splitlines():
        m = RULE.match(line.strip())
        if not m:
            continue
        num, to, action, direction, frm, comment = m.groups()
        destino = re.sub(r"\s+on \S+$", "", re.sub(r"\s*\(v6\)", "", to).strip())
        pm = PUERTOS.match(destino)
        puertos = _expandir(pm.group(1)) if pm else set()
        out.append({"id": int(num), "num": int(num), "to": to.strip(), "port": int(pm.group(1)) if pm and pm.group(1).isdigit() else None, "proto": (pm.group(2) if pm else None) or "", "action": action,
                    "ports": puertos, "unknown": not pm and destino != "Anywhere",          # un perfil de programa («OpenSSH») u otra forma: no se sabe qué abre
                    "dir": direction or "IN", "from": frm.strip(), "comment": comment or "", "v6": "(v6)" in to or "(v6)" in frm,
                    "iface": (re.search(r"on (\S+)", to) or re.search(r"on (\S+)", frm) or [None, None])[1], "label": f"[{num}] {to.strip()}"})
    return out


def app_ports(name: str) -> set[int]:
    """Los puertos de un perfil de programa de ufw («OpenSSH», «Nginx Full»). Vacío si no se pueden saber."""
    rc, out = core.run(["ufw", "app", "info", name])
    puertos: set[int] = set()
    for line in out.splitlines() if rc == 0 else []:
        if line[:1].isspace():                              # los puertos van sangrados, en cualquier idioma
            for parte in line.strip().split("|"):
                m = PUERTOS.match(parte)
                puertos |= _expandir(m.group(1)) if m else set()
    return puertos


def rules() -> tuple[list[dict], str]:
    rc, out = core.run(["ufw", "status", "numbered"])
    if rc != 0:
        return [], out.strip()
    reglas, perfiles = parse_rules(out), {}
    for r in reglas:
        if r["unknown"]:
            nombre = re.sub(r"\s+on \S+$", "", re.sub(r"\s*\(v6\)", "", r["to"]).strip())
            if nombre not in perfiles:
                perfiles[nombre] = app_ports(nombre)
            if perfiles[nombre]:
                r.update(ports=perfiles[nombre], unknown=False)
    return reglas, ""


def outgoing_allowed() -> bool:
    rc, out = core.run(["ufw", "status", "verbose"])
    return "allow (outgoing)" in out.lower() or "allow (salientes)" in out.lower()


DESTINOS = {"user.rules": "/etc/ufw/user.rules", "user6.rules": "/etc/ufw/user6.rules", "ufw": "/etc/default/ufw"}       # el último guarda las políticas por defecto


def files() -> list[str]:
    return list(DESTINOS.values())


def allow(port: int, proto: str = "tcp", src: str | None = None, limit: bool = False) -> tuple[int, str]:
    if src:
        return core.run(["ufw", "allow", "from", src, "to", "any", "port", str(port), "proto", proto])
    return core.run(["ufw", "limit" if limit else "allow", f"{port}/{proto}"])


def _same(r: dict) -> tuple:
    return r["to"], r["action"], r["dir"], r["from"], r["comment"]


def delete_all(rs: list[dict]) -> list[tuple[dict, int, str]]:
    """Borra de una en una, releyendo antes el número de cada regla: abrir un puerto, un bloqueo o el borrado anterior renumeran las demás."""
    out = []
    for r in sorted(rs, key=lambda r: -r["id"]):
        now, err = rules()
        num = next((x["id"] for x in reversed(now) if _same(x) == _same(r)), None)
        if num is None:
            out.append((r, 1, f"no se borró: {err or 'la regla ya no aparece en la lista'}"))
            continue
        rc, o = core.run(["ufw", "--force", "delete", str(num)]); out.append((r, rc, o))
    return out


def harden() -> list[str]:
    rc, o = core.run(["ufw", "default", "deny", "incoming"]); return ["ufw: entrantes denegados por defecto" if rc == 0 else o.strip()]


def restore(d: str) -> list[str]:
    log = []
    for f, destino in DESTINOS.items():
        src = os.path.join(d, f)
        if os.path.exists(src):
            shutil.copy2(src, destino); log.append(f"restaurado {destino}")
    rc, o = core.run(["ufw", "reload"]); log.append("ufw recargado" if rc == 0 else o.strip())
    return log


def save() -> str:
    return ""
