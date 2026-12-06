import functools
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sentinel import core  # noqa: E402


class Env:
    """Entorno aislado: carpetas temporales de estado, registros y configuración; sin notificaciones reales."""

    def __init__(self, fim_paths="", www="", extra=""):
        self.dir = tempfile.mkdtemp(prefix="sentinel_test_")
        self.tree = os.path.join(self.dir, "tree")
        os.makedirs(self.tree)
        conf = os.path.join(self.dir, "sentinel.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write(f"[general]\nenable_desktop = no\nenable_journal = no\n[malware]\nclamav = no\nyara = no\n[fim]\npersistencia = no\npaths = {fim_paths or self.tree}\nwww = {www}\nexcludes = */.git/*,*.log\n[hostcheck]\nsuid_scan = no\n[ban]\nbackend = none\n{extra}\n")
        os.environ.update(SENTINEL_CONF=conf, SENTINEL_STATE=os.path.join(self.dir, "state"), SENTINEL_LOG=os.path.join(self.dir, "log"),
                          SENTINEL_RELEASE_KEY=os.path.join(self.dir, "sin-clave.asc"))
        self.cfg = core.load_config()
        self.alerter = core.Alerter(self.cfg, quiet=True)
        self.allow = core.Allow(self.cfg)
        self.banner = core.Banner(self.cfg, self.alerter, self.allow)

    def write(self, rel, text="x", mode=None):
        p = os.path.join(self.tree, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        if mode:
            os.chmod(p, mode)
        return p

    def events(self, min_sev="info"):
        return core.read_events(0, min_sev)

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


def requiere_gpg(obj):
    """Decorador de pruebas (clase o función) que necesitan gpg. Sin gpg se saltan; pero con SENTINEL_EXIGIR_GPG=1 (la CI de Ubuntu) FALLAN,
    para que una máquina sin gpg no deje la firma sin probar sin que nadie lo note."""
    if shutil.which("gpg"):
        return obj
    if os.environ.get("SENTINEL_EXIGIR_GPG") != "1":
        return unittest.skip("falta gpg")(obj)
    mensaje = "falta gpg y SENTINEL_EXIGIR_GPG=1 lo exige"
    if isinstance(obj, type):
        def setUpClass(cls):
            raise AssertionError(mensaje)
        obj.setUpClass = classmethod(setUpClass)
        return obj

    @functools.wraps(obj)
    def fallar(*args, **kwargs):
        raise AssertionError(mensaje)
    return fallar
