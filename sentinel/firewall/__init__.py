"""Módulo Firewall: decide qué puertos quedan abiertos desde afuera y lo aplica con ufw o iptables.

Es independiente de la detección de Sentinel (que solo avisa y bloquea IPs): se configura en [firewall] y por defecto solo muestra el plan."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import time

from .. import core, plataforma
from . import exposure, iptables, pf_mac, ufw

BACKENDS = {"ufw": ufw, "iptables": iptables}


PROFILES = {"estacion": [], "web": [80, 443], "servidor": [80, 443]}     # perfiles listos; «custom» usa allow_tcp


def parse_restrict(value: str) -> dict[int, list[str]]:
    """«22=100.64.0.0/10|203.0.113.7, 9200=10.0.0.0/8» → {22: [...], 9200: [...]}. Lo inválido se ignora."""
    out: dict[int, list[str]] = {}
    for item in core.csv(value):
        port, _, srcs = item.partition("=")
        if not port.strip().isdigit():
            continue
        ok = []
        for s in srcs.split("|"):
            try:
                ok.append(str(ipaddress.ip_network(s.strip(), strict=False)))
            except ValueError:
                pass
        if ok:
            out[int(port)] = ok
    return out


def settings(cfg=None) -> dict:
    cfg = cfg or core.load_config()
    g = lambda k, d="": cfg.get("firewall", k, fallback=d)
    prof = g("profile", "custom")
    tcp = PROFILES[prof] if prof in PROFILES else [int(x) for x in core.csv(g("allow_tcp", "80,443")) if x.isdigit()]
    return {"backend": g("backend", "auto"), "profile": prof if prof in PROFILES else "custom", "allow_tcp": tcp, "restrict": parse_restrict(g("restrict", "")),
            "allow_udp": [int(x) for x in core.csv(g("allow_udp", "")) if x.isdigit()], "keep_ssh": g("keep_ssh", "yes").lower() in ("yes", "true", "1", "si", "sí"),
            "ssh_limit": g("ssh_limit", "no").lower() in ("yes", "true", "1", "si", "sí")}


def pick(name: str = "auto"):
    """auto = ufw si está activo; si no, iptables."""
    if name in BACKENDS:
        return BACKENDS[name] if BACKENDS[name].available() else None
    if ufw.available() and ufw.active():
        return ufw
    return iptables if iptables.available() else (ufw if ufw.available() else None)


def _socket_ports() -> list[int]:
    """Con activación por socket (Ubuntu 22.10 en adelante) quien escucha hasta la primera conexión es systemd, no sshd."""
    out = []
    for unit in ("ssh.socket", "sshd.socket"):
        if core.run(["systemctl", "is-active", unit])[0] == 0:
            rc, txt = core.run(["systemctl", "show", unit, "-p", "Listen"])
            out += [int(p) for p in re.findall(r"[:=](\d+) \(Stream\)", txt)] if rc == 0 else []
    return out


def ports_of(r: dict) -> set:
    return set(r.get("ports") or ()) or ({r["port"]} if r["port"] else set())


def ssh_ports(ss_text: str | None = None) -> dict:
    """Puertos donde este equipo SIRVE ssh (sshd escuchando) y desde qué IPs hay sesiones abiertas ahora.
    Las conexiones ssh que este equipo hace hacia otros (despliegues) son salientes y no dependen de estas reglas."""
    real = ss_text is None
    if real:
        rc, ss_text = core.run(["ss", "-tlnpH"])
    ports = set(_socket_ports()) if real else set()
    for line in ss_text.splitlines():
        if "sshd" in line:
            m = re.search(r":(\d+)\s", line)
            if m:
                ports.add(int(m.group(1)))
    sessions = []
    if ports:
        rc, est = core.run(["ss", "-tnH", "state", "established"])
        for line in est.splitlines():
            f = line.split()
            if len(f) >= 4 and any(f[2].rsplit(":", 1)[-1] == str(p) for p in ports):
                sessions.append(f[3].rsplit(":", 1)[0].strip("[]"))
    return {"ports": sorted(ports), "sessions": sorted(set(sessions))}


def plan(rules: list[dict], conf: dict, ssh: dict, outgoing_ok: bool = True) -> dict:
    """Qué reglas sobran, cuáles faltan y cuáles se dejan (sin tocar nada)."""
    restrict = conf.get("restrict", {})
    keep_ports = set(conf["allow_tcp"]) | set(conf["allow_udp"]) | (set(ssh.get("ports", [])) if conf["keep_ssh"] else set()) | set(restrict)
    remove, keep, review = [], [], []
    for r in rules:
        if r["action"] != "ALLOW" or r["dir"] != "IN":
            keep.append(r); continue
        local = r["from"].startswith(("127.", "::1")) or r["iface"] in ("lo", "tailscale0")
        if local:
            keep.append(r)
        elif r["port"] in restrict:             # puerto limitado a ciertos orígenes: «desde cualquiera» sobra
            if r["from"] in restrict[r["port"]]:
                keep.append(r)
            elif r["from"].lower().startswith("anywhere"):
                remove.append(r)
            else:
                review.append(r)
        elif r["port"] is None and ports_of(r) and ports_of(r) <= set(restrict) and r["from"].lower().startswith("anywhere"):
            remove.append(r)                    # todo lo que abre debe quedar limitado a ciertos orígenes
        elif r["port"] is None and ports_of(r) and ports_of(r) & keep_ports:       # perfil, lista o rango que incluye algo que se queda
            (keep if ports_of(r) <= keep_ports - set(restrict) else review).append(r)
        elif r.get("unknown") and not ports_of(r):                                  # no se sabe qué abre: no se cierra a ciegas
            review.append(r)
        elif r["port"] in keep_ports:
            keep.append(r)
        elif r["from"].lower().startswith("anywhere"):
            remove.append(r)
        else:
            review.append(r)          # permiso para un equipo concreto: lo decide una persona
    # «limit» también deja pasar: si no contara, al «abrir» el puerto se cambiaría por «allow» y se perdería el límite de intentos
    present = {p for r in rules if r not in remove and r["action"] in ("ALLOW", "LIMIT") and r["dir"] == "IN" and r["from"].lower().startswith("anywhere") for p in ports_of(r)}
    missing = sorted(p for p in keep_ports if p not in present and p not in restrict)
    have_from = {(r["port"], r["from"]) for r in rules if r["action"] == "ALLOW" and r["dir"] == "IN"}
    missing_from = [(p, s) for p, srcs in sorted(restrict.items()) for s in srcs if (p, s) not in have_from]
    return {"remove": remove, "keep": keep, "review": review, "missing": missing, "missing_from": missing_from, "keep_ports": sorted(keep_ports), "ssh": ssh, "safe": outgoing_ok, "restrict": restrict}


def ssh_afectado(ssh_puertos, restrict: dict, cerrados: set) -> set:
    """Los puertos donde sirve SSH que el plan limita a ciertos orígenes o cierra del todo."""
    return set(ssh_puertos) & (set(restrict) | set(cerrados))


def origen_sesion_ssh(env: dict | None = None, who: str | None = None) -> tuple[str, int | None] | None:
    """(IP de origen, puerto de este equipo) de la sesión SSH desde la que se ejecuta esto, o None si no es una sesión SSH.
    Primero el entorno (SSH_CONNECTION o SSH_CLIENT); bajo sudo puede no llegar, y entonces se busca en «who» la línea de este terminal."""
    env = os.environ if env is None else env
    f = (env.get("SSH_CONNECTION") or "").split()
    if len(f) >= 4:
        return f[0], int(f[3]) if f[3].isdigit() else None
    f = (env.get("SSH_CLIENT") or "").split()
    if len(f) >= 3:
        return f[0], int(f[2]) if f[2].isdigit() else None
    if who is None:
        try:
            tty = os.ttyname(0).replace("/dev/", "")
        except OSError:
            return None
        who = core.run(["who"], 10)[1]
    else:
        tty = ""
    for line in who.splitlines():
        m = re.match(r"^\S+\s+(\S+)\s.*\((\S+?)\)\s*$", line.strip())
        if m and (not tty or m.group(1) == tty):
            try:
                ipaddress.ip_address(m.group(2))
            except ValueError:
                continue                          # «(:0)» o el nombre de un servidor X: no es una IP
            return m.group(2), None
    return None


def sesion_queda_fuera(origen: tuple[str, int | None] | None, restrict: dict, cerrados: set, afectados: set) -> str:
    """Motivo (texto) si el plan dejaría sin acceso a la sesión SSH actual la próxima vez que se conecte; "" si no hay problema o no se sabe."""
    if not origen or not afectados:
        return ""
    ip, puerto = origen
    try:
        dir_ = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return ""
    if dir_.is_loopback:
        return ""
    for q in sorted({puerto} & afectados if puerto else afectados):
        redes = restrict.get(q)
        if redes is None:
            return f"el plan cierra el puerto SSH {q} y esta sesión viene de {ip}"
        if not any(dir_ in ipaddress.ip_network(r, strict=False) for r in redes if (":" in r) == (dir_.version == 6)):
            return f"el plan limita el puerto SSH {q} a {', '.join(redes)} y esta sesión viene de {ip}"
    return ""


def exigir_ssh(conf: dict, ssh: dict, abiertos: set, cerrados: set, probar: int, sin_prueba: bool, origen: tuple[str, int | None] | None = ...) -> list[str]:
    """Las dos barreras de S4. Devuelve el mensaje de rechazo, o [] si se puede seguir.
    1) Si el plan limita o cierra el puerto SSH sin modo prueba (reversión automática), no se aplica salvo «sé lo que hago».
    2) Si esta sesión SSH vendría de un origen que el plan deja fuera, no se aplica (la conexión abierta sobrevivirá, pero no podrías volver a entrar)."""
    afectados = ssh_afectado(ssh["ports"], conf.get("restrict", {}), cerrados - abiertos)
    if not afectados:
        return []
    ori = origen_sesion_ssh() if origen is ... else origen
    motivo = sesion_queda_fuera(ori, conf.get("restrict", {}), cerrados - abiertos, afectados)
    if motivo:
        return [f"No se aplicó nada: {motivo}. La conexión abierta seguiría, pero no podrías abrir otra. Añade tu IP a «restrict» de [firewall], o aplica desde la consola del equipo."]
    if not probar and not sin_prueba:
        return [f"No se aplicó nada: el plan limita o cierra el puerto SSH ({', '.join(map(str, sorted(afectados)))}) y solo se mantiene la conexión ya abierta. Aplícalo a prueba, con reversión automática:  sudo sentinel firewall aplicar --probar 90  (o, si sabes lo que haces, añade --se-lo-que-hago)."]
    return []


def describe(p: dict, backend: str = "") -> list[str]:
    L = [f"Cortafuegos: {backend or '—'}", "Puertos que quedarán abiertos desde afuera: " + (", ".join(map(str, p["keep_ports"])) or "ninguno")
         + (f"  (SSH que sirve este equipo: {p['ssh']['ports']})" if p["ssh"]["ports"] else "  (este equipo no sirve SSH: tus conexiones ssh hacia otros servidores no se tocan)")]
    if p["ssh"]["sessions"]:
        L.append("Sesiones SSH abiertas ahora desde: " + ", ".join(p["ssh"]["sessions"]) + " (la conexión abierta sigue, pero una nueva solo entrará desde los orígenes que permita el plan)")
    L += [f"  • se cerrará  {r['label']}  {r['comment']}".rstrip() for r in p["remove"]] or ["  • no hay reglas que cerrar"]
    L += [f"  • se abrirá   {m}/tcp" for m in p["missing"]]
    L += [f"  • se abrirá   {po}/tcp solo desde {src}" for po, src in p.get("missing_from", [])]
    motivo = lambda r: "sigue abierta a cualquiera" if r["from"].lower().startswith("anywhere") else "permite a un equipo concreto"
    L += [f"  • revisar a mano ({motivo(r)}): {r['label']} desde {r['from']}" for r in p["review"]]
    if not p["safe"]:
        L.append("  ! El tráfico saliente no está permitido por defecto: no se aplica nada para no cortar tus despliegues por SSH.")
    return L


def state(cfg=None) -> dict:
    """Foto completa (la toma root; el panel la lee): backend, reglas, plan y puertos escuchando."""
    conf = settings(cfg)
    if plataforma.ES_MAC:
        return pf_mac.state(conf)
    be = pick(conf["backend"])
    if be is None:
        return {"ok": False, "error": "No hay ufw ni iptables instalado", "conf": conf, "time": core.iso()}
    rules, err = be.rules()
    if err:
        return {"ok": False, "error": err, "backend": be.NAME, "conf": conf, "time": core.iso()}
    ssh = ssh_ports()
    p = plan(rules, conf, ssh, be.outgoing_allowed())
    rc, ss = core.run(["ss", "-tulnpH"])
    open_now = {p for r in rules if r["action"] in ("ALLOW", "LIMIT") and r["from"].lower().startswith("anywhere") for p in ports_of(r)}
    docker, dprot = exposure.docker_published()
    expo = exposure.analyze(ss, open_now, docker, dprot)
    ser = lambda rs: [{k: r[k] for k in ("label", "port", "action", "from", "comment", "v6")} for r in rs]
    return {"ok": True, "backend": be.NAME, "conf": conf, "ssh": ssh, "time": core.iso(), "needs_harden": be.NAME == "iptables" and be.policy() == "ACCEPT", "safe": p["safe"],
            "plan": {"remove": ser(p["remove"]), "review": ser(p["review"]), "missing": p["missing"], "missing_from": [list(x) for x in p["missing_from"]], "keep_ports": p["keep_ports"]},
            "pending": pending(), "rules": ser(rules), "listening": expo, "docker": docker, "docker_protected": dprot, "exposed_count": sum(1 for e in expo if e["status"] in ("docker", "abierto")), "text": describe(p, be.NAME)}


def snapshot_path() -> str:
    return os.path.join(core.state_dir(), "firewall.json")


def save_snapshot(cfg=None) -> dict:
    s = state(cfg)
    core.atomic_write_json(snapshot_path(), s, 0o640, share=True)
    return s


UNIT = "sentinel-fw-revert"
PRUEBA_MINIMA = 30          # segundos: la reversión se programa antes de cambiar nada y no puede vencer mientras se aplica


def pending_path() -> str:
    return os.path.join(core.state_dir(), "fw_pending.json")


PRUEBA_ANTIGUA = 3600


def prueba_abandonada(p: dict | None) -> bool:
    """¿Un pendiente que dejó una versión anterior (sin marca «v») y venció hace rato? Restaurar su copia pisaría todo lo hecho desde entonces."""
    return bool(p) and p.get("v") != 2 and p.get("deadline", 0) + PRUEBA_ANTIGUA < core.now()


def pending() -> dict | None:
    p = core.read_json(pending_path(), None)
    return p if p and p.get("deadline", 0) > core.now() else None


def forget_pending() -> None:
    try:
        os.remove(pending_path())
    except OSError:
        pass


def _sentinel_bin() -> str:
    return shutil.which("sentinel") or "/usr/bin/sentinel"


def confirm(cfg=None) -> list[str]:
    """Los cambios probados se aceptan: se cancela la reversión automática y se guardan las reglas (a prueba no se guardaron, y sin esto un reinicio las perdería)."""
    if plataforma.ES_MAC:
        return pf_mac.confirm()
    p = core.read_json(pending_path(), None)
    core.run(["systemctl", "stop", UNIT + ".timer"])
    forget_pending()
    if not p:
        return ["No había cambios pendientes de confirmar."]
    log = ["Cambios confirmados: ya no se revertirán."]
    be = pick(settings(cfg)["backend"])
    guardado = be.save() if be else ""
    if guardado:
        log.append(guardado)
    return log


def restore(d: str | None = None, use_pending: bool = False, cfg=None) -> list[str]:
    """Vuelve a las reglas de una copia (la pendiente, la que se indique o la más reciente)."""
    if not core.is_root():
        return ["Necesita administrador: ejecuta  sudo sentinel firewall restaurar"]
    if plataforma.ES_MAC:
        return pf_mac.restore(d, use_pending)
    p = core.read_json(pending_path(), None)
    if use_pending:
        if prueba_abandonada(p):
            forget_pending()
        if not p or prueba_abandonada(p):                   # ya se confirmó, se revirtió o es de hace mucho: no se toca nada
            return ["No había cambios pendientes de revertir."]
        d = p.get("copy")
    if not d:
        base = core.state_dir()
        copies = sorted(x for x in os.listdir(base) if x.startswith("firewall-copia-")) if os.path.isdir(base) else []
        d = os.path.join(base, copies[-1]) if copies else None
    if not d or not os.path.isdir(d):
        return ["No encontré ninguna copia de las reglas para restaurar."]
    be = pick(settings(cfg)["backend"])
    if be is None:
        return ["No hay ufw ni iptables instalado."]
    log = [f"Restaurando desde {d}"] + be.restore(d)
    core.run(["systemctl", "stop", UNIT + ".timer"])
    forget_pending()
    guardado = be.save()          # para que un reinicio no vuelva a las reglas que se acaban de deshacer (ufw guarda solo)
    if guardado:
        log.append(guardado)
    log += _reponer_bloqueos(be.NAME, cfg)          # la copia no sabe de los bloqueos puestos o caducados desde que se hizo
    mark_applied()
    return log


def _reponer_bloqueos(backend: str, cfg=None) -> list[str]:
    cfg = cfg or core.load_config()
    try:
        return core.Banner(cfg, core.Alerter(cfg, quiet=True), core.Allow(cfg)).resincronizar(backend)
    except (OSError, ValueError, KeyError) as e:
        return [f"No pude reponer los bloqueos de Sentinel ({type(e).__name__})."]


def mark_applied() -> None:
    """Anota que Sentinel mismo cambió el firewall (para no avisar de cambios propios)."""
    try:
        core.atomic_write_json(os.path.join(core.state_dir(), "fw_applied.json"), {"at": core.now()}, 0o640, share=True)
    except OSError:
        pass


def _rule_key(r: dict) -> tuple:
    return (re.sub(r"^\[\s*\d+\]\s*", "", r["label"]), r["action"], r["from"], r.get("comment", ""))


def _is_loopback(r: dict) -> bool:
    """Reglas «Anywhere on lo» (IPv4 o IPv6): solo hablan del propio equipo."""
    return re.sub(r"^\[\s*\d+\]\s*", "", r.get("label", "")).lower().startswith(("anywhere on lo", "anywhere (v6) on lo"))


def diff_snapshots(old: dict, new: dict) -> dict:
    """Qué reglas aparecieron o desaparecieron y qué puertos de Docker quedaron expuestos entre dos fotos."""
    o, n = {_rule_key(r): r for r in old.get("rules", [])}, {_rule_key(r): r for r in new.get("rules", [])}
    od = {(e["proto"], e["port"]) for e in old.get("listening", []) if e.get("status") == "docker"}
    return {"added": [n[k] for k in n if k not in o], "removed": [o[k] for k in o if k not in n],
            "docker": [e for e in new.get("listening", []) if e.get("status") == "docker" and (e["proto"], e["port"]) not in od]}


def watch(cfg, alerter) -> dict | None:
    """Toma la foto del firewall y avisa si alguien cambió las reglas por fuera de Sentinel (programa, otro administrador, un atacante)."""
    if plataforma.ES_MAC:
        pf_mac.reafirmar(alerter)          # macOS olvida las reglas al reiniciar; y lo que quedó «a prueba» sin confirmar se revierte
    else:
        p = core.read_json(pending_path(), None)
        if prueba_abandonada(p) and core.is_root():
            forget_pending()
            alerter.emit("medium", "firewall", "prueba_antigua", "Quedaba sin cerrar una prueba del cortafuegos de una versión anterior. No se cambió ninguna regla: revisa que estén como quieres", key=f"fw:vieja:{int(p.get('deadline', 0))}")
        elif p and p.get("deadline", 0) + 5 <= core.now() and core.is_root():      # el temporizador no llegó a actuar (reinicio, fallo)
            restore(use_pending=True, cfg=cfg)
            alerter.emit("medium", "firewall", "prueba_revertida", "Los cambios del cortafuegos a prueba no se confirmaron a tiempo: se volvió a las reglas anteriores", key=f"fw:revert:{int(p.get('deadline', 0))}")
    prev = core.read_json(snapshot_path(), None)
    s = save_snapshot(cfg)
    if not prev or not prev.get("ok") or not s.get("ok"):
        return None
    mine = core.read_json(os.path.join(core.state_dir(), "fw_applied.json"), None)
    if mine and core.now() - mine.get("at", 0) < 180:       # cambios hechos por Sentinel: no se avisan
        return None
    d = diff_snapshots(prev, s)
    for r in d["added"]:
        if _is_loopback(r):
            continue                                   # permitir el loopback no abre nada hacia afuera
        wide = r["action"] == "ALLOW" and r["from"].lower().startswith("anywhere")
        alerter.emit("high" if wide else "medium", "firewall", "regla_nueva", f"Se agregó una regla al firewall fuera de Sentinel: {r['label']} {r['action']} desde {r['from']}" + (" (abierta a cualquiera)" if wide else ""), key=f"fw:add:{_rule_key(r)}")
    for r in d["removed"]:
        if _is_loopback(r):
            continue
        alerter.emit("medium" if r["action"] == "DENY" else "low", "firewall", "regla_quitada", f"Se quitó una regla del firewall fuera de Sentinel: {r['label']} {r['action']} desde {r['from']}", key=f"fw:del:{_rule_key(r)}")
    for e in d["docker"]:
        alerter.emit("high", "firewall", "docker_expuesto", f"Docker publicó el puerto {e['proto']}/{e['port']} en todas las interfaces y salta el firewall", key=f"fw:docker:{e['proto']}:{e['port']}")
    return d


def apply(cfg=None, harden: bool = False, state_dir: str | None = None, conf_dirs: list[str] | None = None, probar: int = 0, sin_prueba: bool = False, origen=...) -> list[str]:
    """Aplica el plan: copia de las reglas, abre lo que falta, cierra lo que sobra y comprueba que el SSH siga permitido."""
    if not core.is_root():
        return ["Necesita administrador: ejecuta  sudo sentinel firewall aplicar"]
    conf = settings(cfg)
    if prueba_abandonada(core.read_json(pending_path(), None)):
        forget_pending()
    if os.path.exists(pending_path()):          # una segunda prueba tomaría como «anterior» lo que aún no se confirmó
        return ["No se aplicó nada: hay cambios a prueba sin confirmar. Acéptalos con  sudo sentinel firewall confirmar  o deshazlos con  sudo sentinel firewall restaurar --pendiente"]
    if probar:
        probar = max(probar, PRUEBA_MINIMA)
    if plataforma.ES_MAC:
        ssh = pf_mac.ssh_ports()
        quiero = pf_mac.deseado(conf, ssh)
        abiertos = set(quiero["tcp"]) | set(quiero["udp"])
        rechazo = exigir_ssh(conf, ssh, abiertos, set(ssh["ports"]), probar, sin_prueba, origen)          # en pf todo lo no abierto queda cerrado
        return rechazo or pf_mac.apply(conf, probar)
    be = pick(conf["backend"])
    if be is None:
        return ["No hay ufw ni iptables instalado."]
    rules, err = be.rules()
    if err:
        return [f"No pude leer las reglas: {err}"]
    ssh = ssh_ports()
    p = plan(rules, conf, ssh, be.outgoing_allowed())
    rechazo = exigir_ssh(conf, ssh, set(p["keep_ports"]) - set(conf["restrict"]), {q for r in p["remove"] for q in ports_of(r)}, probar, sin_prueba, origen)
    if rechazo:
        return rechazo
    if not p["safe"]:
        return ["No se aplicó nada (el tráfico saliente no está permitido: podría cortar tus despliegues por SSH)."]
    if probar and not (shutil.which("systemd-run") and os.path.isdir("/run/systemd/system")):
        return ["No se aplicó nada: para probar con reversión automática hace falta systemd (usa aplicar sin --probar)."]
    d = os.path.join(state_dir or core.state_dir(), "firewall-copia-" + time.strftime("%Y%m%d-%H%M%S"))
    log = []
    try:
        os.makedirs(d, exist_ok=True)
        for f in (conf_dirs if conf_dirs is not None else be.files()):
            if os.path.exists(f):
                shutil.copy2(f, d)
        if be.NAME == "iptables":
            for fam, tool in iptables.TOOLS:
                if shutil.which(tool):
                    rc, out = core.run([tool + "-save"])
                    if rc != 0:
                        raise OSError(0, out.strip()[-160:])
                    with open(os.path.join(d, f"{tool}.rules"), "w") as fh:
                        fh.write(out)
    except OSError as e:
        return [f"No se aplicó nada: no pude guardar la copia de las reglas ({e.strerror})"]
    log.append(f"Copia de las reglas en {d}")
    if probar:          # la red de seguridad va ANTES de cambiar nada: así sirve aunque este proceso se interrumpa
        core.atomic_write_json(pending_path(), {"v": 2, "copy": d, "deadline": core.now() + probar, "seconds": probar}, 0o640, share=True)
        core.run(["systemctl", "reset-failed", UNIT + ".service", UNIT + ".timer"])
        rc, o = core.run(["systemd-run", "--unit", UNIT, "--on-active", f"{probar}s", _sentinel_bin(), "firewall", "restaurar", "--pendiente"])
        if rc != 0:
            forget_pending()
            return log + [f"No se aplicó nada: no pude programar la reversión automática ({o.strip()[-160:]})."]
    sin_abrir = []
    for port in p["missing"]:
        rc, out = be.allow(port, "udp" if port in conf["allow_udp"] and port not in conf["allow_tcp"] else "tcp", limit=conf["ssh_limit"] and port in ssh["ports"])
        log.append(f"abrir {port}: {'ok' if rc == 0 else out.strip()}")
        sin_abrir += [port] if rc != 0 else []
    for port, src in p["missing_from"]:
        rc, out = be.allow(port, "tcp", src)
        log.append(f"abrir {port} solo desde {src}: {'ok' if rc == 0 else out.strip()}")
        sin_abrir += [port] if rc != 0 else []
    cerrar = [r for r in p["remove"] if not ports_of(r) & set(sin_abrir)]          # sin su sustituta abierta, la regla vieja se deja
    log += [f"se deja {r['label']}: no se pudo abrir lo que la sustituye" for r in p["remove"] if r not in cerrar]
    for r, rc, out in be.delete_all(cerrar):
        log.append(f"cerrar {r['label']}: {'ok' if rc == 0 else out.strip()}")
    after, _ = be.rules()
    still = {p for r in after if r["action"] in ("ALLOW", "LIMIT") for p in ports_of(r)}
    for port in (ssh["ports"] if conf["keep_ssh"] else []):
        if port not in still:
            rc, out = be.allow(port); log.append(f"SSH {port}/tcp se había perdido: {'restaurado' if rc == 0 else 'NO se pudo restaurar: ' + out.strip()}")
            sin_abrir += [port] if rc != 0 else []
    if harden:          # solo con todo lo necesario abierto: denegar por defecto con un puerto sin abrir dejaría fuera
        if sin_abrir:
            log.append(f"No se deniega por defecto: no se pudo abrir {', '.join(map(str, sorted(set(sin_abrir))))}.")
        else:
            log += be.harden()
    sv = be.save() if not probar else ""
    if sv:
        log.append(sv)
    mark_applied()
    if probar:
        if not os.path.exists(pending_path()):          # venció mientras se aplicaba: lo añadido después también se deshace
            log += ["La prueba venció mientras se aplicaba; deshago los cambios.", *restore(d, cfg=cfg)]
        else:
            log.append(f"Cambios aplicados A PRUEBA: confírmalos en {probar} s con  sudo sentinel firewall confirmar  o se revertirán solos.")
    return log


def set_config(key: str, value: str, path: str | None = None) -> None:
    """Cambia un valor de [firewall] en sentinel.conf (valida antes de escribir)."""
    if key == "backend" and value not in ("auto", "ufw", "iptables"):
        raise ValueError("backend inválido")
    elif key in ("allow_tcp", "allow_udp"):
        vals = core.csv(value)
        if not all(v.isdigit() and 1 <= int(v) <= 65535 for v in vals) or len(vals) > 20:
            raise ValueError("puertos inválidos")
        value = ",".join(vals)
    elif key == "profile":
        if value not in ("custom", *PROFILES):
            raise ValueError("perfil inválido")
    elif key == "restrict":
        items = core.csv(value)
        if len(items) > 20 or len(parse_restrict(value)) != len(items) or any(len(parse_restrict(i).get(int(i.partition("=")[0] or 0), [])) != len(i.partition("=")[2].split("|")) for i in items if i.partition("=")[0].isdigit()):
            raise ValueError("formato: 22=100.64.0.0/10|203.0.113.7, 9200=10.0.0.0/8")
        value = ", ".join(items)
    elif key in ("keep_ssh", "ssh_limit"):
        if value not in ("yes", "no"):
            raise ValueError("debe ser yes o no")
    else:
        raise ValueError("clave desconocida")
    path = path or core.conf_path()
    txt = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
    m = re.search(r"^\[firewall\]\s*$", txt, re.M)
    if not m:
        txt = txt.rstrip("\n") + f"\n\n[firewall]\n{key} = {value}\n"
    else:
        end = re.search(r"^\[", txt[m.end():], re.M)
        sec_end = m.end() + end.start() if end else len(txt)
        sec = txt[m.end():sec_end]
        k = re.search(rf"^{key}\s*=.*$", sec, re.M)
        sec = sec[:k.start()] + f"{key} = {value}" + sec[k.end():] if k else sec.rstrip("\n") + f"\n{key} = {value}\n" + ("\n" if end else "")
        txt = txt[:m.end()] + sec + txt[sec_end:]
    with open(path, "w", encoding="utf-8") as f:
        f.write(txt)
