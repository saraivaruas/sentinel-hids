"""Actualizaciones: detecta si hay una versión nueva publicada en GitHub y la instala de forma verificada.

Seguridad: solo se descarga desde las publicaciones (Releases) del repositorio configurado, por HTTPS; la huella SHA-256 del archivo debe coincidir
con la de SHA256SUMS; el paquete debe llamarse «sentinel» y traer exactamente la versión anunciada; y nunca se instala una versión menor o igual
a la actual. Instalar necesita administrador. Para no consultar nada: [update] check = no."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request

from . import core, plataforma

TTL = 6 * 3600
MAX_BYTES = 30 * 1024 * 1024
HOSTS_OK = ("github.com", "githubusercontent.com")


def vtuple(v: str) -> tuple:
    n = [int(x) for x in re.findall(r"\d+", (v or "").split("-")[0])][:3]
    return tuple(n + [0] * (3 - len(n)))


def repo_of(cfg) -> str:
    r = cfg.get("update", "repo", fallback="saraivaruas/sentinel-hids")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", r):
        raise ValueError("repositorio inválido")
    return r


def parse_release(js: dict, repo: str) -> dict | None:
    """Del JSON de la API de GitHub a lo que necesitamos. None si es borrador o prerelease."""
    if not js or js.get("draft") or js.get("prerelease") or not js.get("tag_name"):
        return None
    prefix = f"https://github.com/{repo}/releases/download/"
    assets = {a["name"]: a["browser_download_url"] for a in js.get("assets", []) if str(a.get("browser_download_url", "")).startswith(prefix)}
    return {"version": js["tag_name"].lstrip("v"), "tag": js["tag_name"], "notes": (js.get("body") or "")[:2500], "url": js.get("html_url", ""), "published": js.get("published_at", ""), "assets": assets}


def _get(url: str, timeout: float = 8, limit: int = 2_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel-hids-update", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        host = (r.geturl().split("/")[2] if "//" in r.geturl() else "")
        if not any(host == h or host.endswith("." + h) for h in HOSTS_OK):
            raise ValueError("redirección a un servidor no permitido")
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("archivo demasiado grande")
    return data


def cache_path() -> str:
    return os.path.join(core.state_dir(), "update_check.json")


def check(cfg=None, force: bool = False, current: str | None = None) -> dict:
    cfg = cfg or core.load_config()
    current = current or core.VERSION
    base = {"current": current, "latest": current, "available": False, "checked_at": 0, "error": None, "enabled": cfg.getboolean("update", "check", fallback=True)}
    if not base["enabled"]:
        return base
    c = core.read_json(cache_path())
    if c and not force and core.now() - c.get("checked_at", 0) < TTL and c.get("current") == current:
        return c
    try:
        repo = repo_of(cfg)
        rel = parse_release(json.loads(_get(f"https://api.github.com/repos/{repo}/releases/latest")), repo)
    except Exception as e:   # sin internet o GitHub caído: no es un error grave, se reintenta más tarde
        code = "sin_publicaciones" if isinstance(e, urllib.error.HTTPError) and e.code == 404 else "sin_conexion" if isinstance(e, (urllib.error.URLError, OSError)) else type(e).__name__
        out = dict(c or base, error=code, checked_at=core.now(), current=current)
        out["available"] = bool(out.get("available")) and vtuple(out.get("latest", current)) > vtuple(current)
        core.atomic_write_json(cache_path(), out, 0o644) if core.is_root() else None
        return out
    out = dict(base, checked_at=core.now())
    if rel:
        out.update(latest=rel["version"], available=vtuple(rel["version"]) > vtuple(current), notes=rel["notes"], release_url=rel["url"], published=rel["published"], assets=sorted(rel["assets"]), asset_urls=rel["assets"])
    try:
        core.atomic_write_json(cache_path(), out, 0o644)
    except OSError:
        pass
    return out


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def expected_hash(sums_text: str, name: str) -> str | None:
    for ln in sums_text.splitlines():
        parts = ln.split()
        if len(parts) == 2 and parts[1].lstrip("*") == name and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            return parts[0]
    return None


SIN_CLAVE = ("Este equipo no tiene la clave de firma de Sentinel (release-key.asc), así que no puede comprobar quién publicó la actualización. "
             "No se instaló nada. Para tenerla, reinstala desde la última versión publicada (https://github.com/saraivaruas/sentinel-hids/releases): "
             "con el .deb o el .pkg, o con el instalador que trae el archivo .tar.gz. "
             "Si de verdad quieres actualizar sin firma, pon «require_signature = no» en la sección [update] de sentinel.conf (no se recomienda).")


def _instalar(cfg, log, est: dict) -> tuple[bool, str]:
    """El trabajo de `install`. Va anotando en `est` en qué etapa está, para que quien llama deje el registro del intento."""
    if not core.is_root():
        return False, "Instalar una actualización necesita permisos de administrador (usa sudo o el botón del panel)."
    info = check(cfg, force=True)
    if info.get("error") and not info.get("asset_urls"):
        return False, f"No se pudo consultar GitHub: {error_text(info['error'])}."
    if not info.get("available"):
        return True, f"Ya tienes la última versión ({info['current']})."
    ver, urls = info["latest"], info.get("asset_urls", {})
    est.update(desde=info["current"], hacia=ver, etapa="descarga")
    prefix = f"https://github.com/{repo_of(cfg)}/releases/download/"
    deb_name, sums_name, tgz_name = f"sentinel_{ver}_all.deb", "SHA256SUMS", f"sentinel-{ver}.tar.gz"
    use_deb = bool(shutil.which("dpkg-deb") and shutil.which("apt-get") and deb_name in urls)
    name = deb_name if use_deb else tgz_name
    if name not in urls or sums_name not in urls or not all(urls[n].startswith(prefix) for n in (name, sums_name)):
        return False, f"La publicación {ver} no trae los archivos esperados ({name} y {sums_name})."
    tmp = tempfile.mkdtemp(prefix="sentinel-update-")
    os.chmod(tmp, 0o700)
    try:
        log(f"Descargando {name}…")
        path = os.path.join(tmp, name)
        with open(path, "wb") as f:
            f.write(_get(urls[name], 60, MAX_BYTES))
        sums_raw = _get(urls[sums_name])
        sums = sums_raw.decode("utf-8", "replace")
        from . import sigcheck
        # «auto» y «yes» exigen firma. Sin la clave pública no hay con qué comprobarla, y la huella SHA-256 de la misma publicación no sirve de
        # autenticación (quien escriba en GitHub controla ambas): se rechaza. Solo «no», decisión explícita del usuario, se conforma con la huella.
        need = sigcheck.policy(cfg) != "no"
        est["etapa"] = "clave"
        if need and not os.path.exists(sigcheck.key_path()):
            return False, SIN_CLAVE
        est["etapa"] = "firma"
        if need:
            sig_url = urls.get(sums_name + ".asc")
            if not sig_url or not sig_url.startswith(prefix):
                return False, "Esta publicación no trae la firma (SHA256SUMS.asc) y este equipo exige firma. No se instaló nada."
            ok, why = sigcheck.verify(sums_raw, _get(sig_url), None)
            if not ok:
                return False, f"La firma de la publicación no es válida: {why}. No se instaló nada."
            log("Firma verificada ✔")
        else:
            log("Aviso: [update] require_signature = no: no se exige firma; solo se verifica la huella SHA-256, que controla quien publica en GitHub.")
        est["etapa"] = "huella"
        want, got = expected_hash(sums, name), _sha256(path)
        if not want or want != got:
            return False, "La huella SHA-256 NO coincide: el archivo descargado no es el publicado. No se instaló nada."
        log("Huella verificada ✔")
        est["etapa"] = "paquete"
        import subprocess
        if use_deb:
            rc, out = core.run(["dpkg-deb", "--field", path, "Package", "Version"], 20)
            f = dict(ln.split(": ", 1) for ln in out.splitlines() if ": " in ln)
            if f.get("Package") != "sentinel" or f.get("Version") != ver:
                return False, "El paquete descargado no es Sentinel " + ver + ". No se instaló nada."
            xdir = os.path.join(tmp, "deb-x")
            rc, out = core.run(["dpkg-deb", "-x", path, xdir], 120)
            if rc != 0:
                return False, "No se pudo abrir el paquete descargado para probarlo (" + out.strip()[-200:] + "). No se instaló nada."
            nuevo = os.path.join(xdir, "opt", "sentinel")
        else:
            import tarfile
            with tarfile.open(path) as t:
                t.extractall(tmp, filter="data") if hasattr(tarfile, "data_filter") else t.extractall(tmp)
            d = next(os.path.join(tmp, x) for x in os.listdir(tmp) if x.startswith("sentinel-") and os.path.isdir(os.path.join(tmp, x)))
            instalador = [os.path.join(d, "install-mac.sh")] if plataforma.ES_MAC else [os.path.join(d, "install.sh"), "--sin-limpiar"]
            if plataforma.ES_MAC and not os.path.isfile(instalador[0]):
                return False, f"La publicación {ver} todavía no trae el instalador de macOS. No se instaló nada."
            nuevo = d
        est["etapa"] = "comprobacion"
        log("Probando el código nuevo con el Python de este equipo…")
        ok, why = comprobar_codigo(nuevo, ver)
        if not ok:
            return False, why
        log("Código nuevo probado ✔")
        est["etapa"] = "instalacion"
        if use_deb:
            log("Instalando el paquete…")
            env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
            r = subprocess.run(["apt-get", "install", "-y", "-o", "Dpkg::Options::=--force-confold", path], capture_output=True, text=True, env=env, timeout=600, check=False)
        else:
            r = subprocess.run(instalador, capture_output=True, text=True, timeout=900, check=False)
        if r.returncode != 0:
            return False, "La instalación falló:\n" + (r.stdout + r.stderr)[-600:]
        core.atomic_write_json(cache_path(), dict(info, current=ver, available=False), 0o644)
        est["etapa"] = "listo"
        return True, f"Sentinel actualizado a la versión {ver}."
    except Exception as e:
        return False, f"No se pudo actualizar: {type(e).__name__}: {e}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


PRUEBA_SEGUNDOS = 60
# Lo que ejecuta la prueba: importa lo mismo que arranca el monitor y dice la versión. Va con -I (ignora PYTHONPATH y la carpeta actual) y -B (no deja .pyc).
PRUEBA_CODIGO = ("import sys; print('python %d.%d' % sys.version_info[:2], flush=True); sys.path.insert(0, sys.argv[1]); "
                 "import sentinel.core, sentinel.monitor, sentinel.cli, sentinel.update; print(sentinel.core.VERSION)")


def python_del_monitor(run=None, destino: str = "/opt/sentinel") -> str:
    """El intérprete con que corre el monitor ahora: en Linux el de la unidad de systemd, en macOS el que anotó el instalador en /opt/sentinel/python.
    Si no se puede saber (un contenedor sin systemd), el que está ejecutando esta actualización."""
    run = run or core.run
    try:
        if plataforma.ES_MAC:
            with open(os.path.join(destino, "python"), encoding="utf-8") as f:
                py = f.read().strip()
        else:
            m = re.search(r"path=(\S+)", run(["systemctl", "show", "-p", "ExecStart", "--value", "sentinel-monitor.service"], 5)[1])
            py = m.group(1) if m else ""
    except OSError:
        py = ""
    return py if py and os.path.isabs(py) and os.access(py, os.X_OK) else sys.executable


def comprobar_codigo(raiz: str, version: str, python: str | None = None, run=None) -> tuple[bool, str]:
    """Antes de instalar: ¿el código nuevo arranca con el Python de este equipo? Lo importa en un proceso aparte (tope de 60 s) desde la carpeta
    donde se extrajo y exige que diga la versión anunciada. Devuelve (ok, mensaje)."""
    run = run or core.run
    python = python or python_del_monitor(run)
    rc, out = run([python, "-I", "-B", "-c", PRUEBA_CODIGO, raiz], PRUEBA_SEGUNDOS)
    lineas = [ln.strip() for ln in out.splitlines() if ln.strip()]
    py = next((ln.split()[1] for ln in lineas if ln.startswith("python ")), "")
    donde = f"con el Python {py} de este equipo" if py else "con el Python de este equipo"
    if rc == 0 and lineas and lineas[-1] == version:
        return True, ""
    if rc == 0:
        return False, f"El código descargado dice ser la versión {lineas[-1] if lineas else 'desconocida'} y no la {version} que anuncia la publicación. No se instaló nada."
    detalle = (lineas[-1] if lineas else "sin detalle")[:300]
    if rc == 127:
        detalle = "no terminó a tiempo o no se pudo ejecutar: " + detalle
    return False, f"La versión {version} no funciona {donde} ({detalle}). No se instaló nada y se sigue con la versión actual."


ETAPAS = ("descarga", "clave", "firma", "huella", "paquete", "comprobacion", "instalacion", "arranque", "vuelta_atras", "listo")
ETAPA_TEXTO = {"descarga": "la descarga", "clave": "la clave de firma", "firma": "la comprobación de la firma", "huella": "la comprobación de la huella",
               "paquete": "la revisión del paquete", "comprobacion": "la prueba del código nuevo", "instalacion": "la instalación",
               "arranque": "el arranque del monitor", "vuelta_atras": "la vuelta a la versión anterior"}


def ultimo_path() -> str:
    return os.path.join(core.state_dir(), "update_ultimo.json")


def ultimo() -> dict | None:
    """El registro del último intento de instalar una versión nueva (None si nunca hubo uno)."""
    r = core.read_json(ultimo_path())
    return r if isinstance(r, dict) and r.get("etapa") else None


def describir(r: dict | None) -> str:
    """El último intento en una frase, para `sentinel status` y el panel."""
    if not r:
        return ""
    fecha = time.strftime("%Y-%m-%d %H:%M", time.localtime(r.get("ts", 0)))
    ruta = f"de la {r.get('desde') or '?'} a la {r.get('hacia') or '?'}"
    auto = " (automática)" if r.get("automatica") else ""
    if r.get("ok"):
        return f"{fecha}{auto}: {ruta}, listo."
    return f"{fecha}{auto}: {ruta}, falló en {ETAPA_TEXTO.get(r.get('etapa'), r.get('etapa'))}: {r.get('motivo') or 'sin detalle'}"


def _registrar(cfg, est: dict, ok: bool, msg: str, automatica: bool) -> None:
    """Deja `update_ultimo.json`. Un fallo al escribirlo nunca estropea la actualización."""
    reg = {"ts": int(core.now()), "desde": est.get("desde"), "hacia": est.get("hacia"), "ok": bool(ok), "etapa": "listo" if ok else est.get("etapa") or "descarga",
           "motivo": (msg or "")[:600], "automatica": bool(automatica), "vuelta_atras": est.get("vuelta_atras")}
    previo = ultimo()
    try:
        core.atomic_write_json(ultimo_path(), reg, 0o644)
    except OSError:
        pass
    try:
        _avisar(cfg, reg, previo)
    except Exception:    # el aviso es un extra: nunca debe cambiar el resultado de la actualización
        pass


GRAVEDAD = {"descarga": "low", "clave": "medium", "firma": "high", "huella": "high", "paquete": "high", "comprobacion": "high", "instalacion": "high", "arranque": "high"}


def _texto_aviso(reg: dict) -> str:
    etapa, hacia, motivo = reg["etapa"], reg.get("hacia") or "nueva", (reg.get("motivo") or "").strip()
    if reg.get("vuelta_atras") == "fallida" or etapa == "vuelta_atras":
        return (f"La actualización a la versión {hacia} falló y no se pudo volver a la anterior ({motivo}). El monitor de Sentinel puede haber quedado detenido: "
                "revisa «sudo systemctl status sentinel-monitor» (o «sudo sentinel status») ahora.")
    if reg.get("vuelta_atras") == "hecha":
        return f"La actualización a la versión {hacia} no funcionó y Sentinel volvió solo a la versión anterior ({reg.get('desde')}). {motivo}"
    if etapa in ("firma", "huella", "paquete"):
        return (f"La actualización automática a la versión {hacia} falló al comprobar lo descargado: {motivo} No se instaló nada. "
                "Puede ser una publicación alterada: revisa la publicación en GitHub antes de volver a intentarlo.")
    if etapa == "descarga":
        return f"La actualización automática a la versión {hacia} no pudo descargarse: {motivo} No se instaló nada; se reintentará sola más tarde."
    if etapa == "clave":
        return f"La actualización automática a la versión {hacia} no se hizo: este equipo no tiene la clave de firma. {motivo}"
    return f"La actualización automática a la versión {hacia} falló en {ETAPA_TEXTO.get(etapa, etapa)}: {motivo}"


def _avisar(cfg, reg: dict, previo: dict | None) -> None:
    """Avisa de un fallo, una sola vez por par (versión, etapa). Las actualizaciones manuales solo avisan si hubo vuelta atrás (el usuario ve el resto)."""
    if reg["ok"]:
        return                                   # el éxito deja limpio el registro: un fallo futuro de esa misma versión vuelve a avisar
    vuelta = reg.get("vuelta_atras") in ("hecha", "fallida") or reg["etapa"] == "vuelta_atras"
    if not vuelta:
        if not reg["automatica"]:
            return
        if previo and not previo.get("ok") and (previo.get("hacia"), previo.get("etapa")) == (reg.get("hacia"), reg["etapa"]):
            return
    sev = "critical" if reg.get("vuelta_atras") == "fallida" or reg["etapa"] == "vuelta_atras" else GRAVEDAD.get(reg["etapa"], "high")
    clave = f"update:{reg.get('hacia')}:{reg['etapa']}:{time.time_ns()}"       # la deduplicación es la del registro; la del avisador no debe taparla
    core.Alerter(cfg).emit(sev, "update", "fallo", _texto_aviso(reg), key=clave, desde=reg.get("desde"), hacia=reg.get("hacia"), etapa=reg["etapa"])


def install(cfg=None, log=print, automatica: bool = False) -> tuple[bool, str]:
    """Descarga, verifica e instala la versión nueva. Devuelve (éxito, mensaje).

    Cada intento que llega a haber una versión nueva deja su resultado en `update_ultimo.json`."""
    cfg = cfg or core.load_config()
    est: dict = {}
    ok, msg = _instalar(cfg, log, est)
    if est.get("hacia"):
        _registrar(cfg, est, ok, msg, automatica)
    return ok, msg


def automatica(cfg=None, log=print) -> tuple[bool, str]:
    """Lo que ejecuta el temporizador: instala sola la versión nueva, y solo si viene firmada con la clave de este equipo.

    Se apaga con [update] auto = no (o check = no). Dentro de un Snap no hace nada: la tienda ya actualiza."""
    cfg = cfg or core.load_config()
    if os.environ.get("SNAP") or not (cfg.getboolean("update", "check", fallback=True) and cfg.getboolean("update", "auto", fallback=True)):
        return True, "La actualización automática está apagada en este equipo."
    if plataforma.ES_MAC:
        return True, "En macOS todavía no hay actualización automática: usa el botón «Actualizar» del panel o «sudo sentinel update --instalar»."
    from . import pin, sigcheck
    if not os.path.exists(sigcheck.key_path()):
        info = check(cfg, force=True)
        if info.get("available"):          # solo cuenta como intento si de verdad había algo que instalar
            _registrar(cfg, {"desde": info["current"], "hacia": info.get("latest"), "etapa": "clave"}, False, SIN_CLAVE, True)
        return False, SIN_CLAVE
    info = check(cfg, force=True)
    if not info.get("available"):
        return not info.get("error"), f"Sin versión nueva que instalar (tienes la {info['current']})."
    cfg.set("update", "require_signature", "yes")
    # la publicación firmada es la autorización para reiniciar el servicio al instalarla; el permiso se retira al terminar, salga como salga
    with pin.permiso_temporal() if pin.required() else contextlib.nullcontext():
        return install(cfg, log, automatica=True)


ERRORES = {"sin_publicaciones": "todavía no hay versiones publicadas", "sin_conexion": "no hay conexión con GitHub"}


def error_text(code: str | None) -> str:
    return ERRORES.get(code or "", code or "")
