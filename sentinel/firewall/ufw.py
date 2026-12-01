"""Cortafuegos ufw: lee las reglas numeradas, abre y cierra puertos. Lo usa el módulo firewall; Sentinel (detección) no lo conoce."""
from __future__ import annotations

import os
import re
import shutil

from .. import core

NAME = "ufw"
RULE = re.compile(r"^\[\s*(\d+)\]\s+(.+?)\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?: (IN|OUT|FWD))?\s+(.+?)(?:\s+#\s*(.*))?\s*$")


def available() -> bool:
    return bool(shutil.which("ufw"))


def active() -> bool:
    rc, out = core.run(["ufw", "status"])
    return rc == 0 and "active" in out.lower().split("\n")[0] or "activo" in out.lower().split("\n")[0]


def parse_rules(text: str) -> list[dict]:
    """Interpreta «ufw status numbered»."""
    out = []
    for line in text.splitlines():
        m = RULE.match(line.strip())
        if not m:
            continue
        num, to, action, direction, frm, comment = m.groups()
        pm = re.match(r"^(\d+)(?::\d+)?(?:/(tcp|udp))?(?:\s+\(v6\))?$", to.strip())
        out.append({"id": int(num), "num": int(num), "to": to.strip(), "port": int(pm.group(1)) if pm else None, "proto": (pm.group(2) if pm else None) or "", "action": action,
                    "dir": direction or "IN", "from": frm.strip(), "comment": comment or "", "v6": "(v6)" in to or "(v6)" in frm,
                    "iface": (re.search(r"on (\S+)", to) or re.search(r"on (\S+)", frm) or [None, None])[1], "label": f"[{num}] {to.strip()}"})
    return out


def rules() -> tuple[list[dict], str]:
    rc, out = core.run(["ufw", "status", "numbered"])
    return (parse_rules(out) if rc == 0 else []), ("" if rc == 0 else out.strip())


def outgoing_allowed() -> bool:
    rc, out = core.run(["ufw", "status", "verbose"])
    return "allow (outgoing)" in out.lower() or "allow (salientes)" in out.lower()


def files() -> list[str]:
    return ["/etc/ufw/user.rules", "/etc/ufw/user6.rules"]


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
    for f in ("user.rules", "user6.rules"):
        src = os.path.join(d, f)
        if os.path.exists(src):
            shutil.copy2(src, "/etc/ufw/" + f); log.append(f"restaurado {f}")
    rc, o = core.run(["ufw", "reload"]); log.append("ufw recargado" if rc == 0 else o.strip())
    return log


def save() -> str:
    return ""
