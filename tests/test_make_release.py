"""El archivo que se publica sale de lo versionado en git: no puede llevarse carpetas de trabajo ni borradores del equipo donde se arma."""
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "packaging", "make-release.sh")


def _lineas():
    with open(SCRIPT, encoding="utf-8") as f:
        return f.read().splitlines()


def _bloque_tarball() -> str:
    """Las órdenes que arman el tarball, tal como están en make-release.sh (entre sus marcas de inicio y fin)."""
    ls = _lineas()
    i = next(n for n, ln in enumerate(ls) if ln.startswith("# --- tarball: inicio"))
    j = next(n for n, ln in enumerate(ls) if ln.startswith("# --- tarball: fin"))
    return "set -euo pipefail\n" + "\n".join(ls[i + 1:j])


def _git(d, *args):
    entorno = dict(os.environ, GIT_AUTHOR_NAME="Prueba", GIT_AUTHOR_EMAIL="prueba@example.com",
                   GIT_COMMITTER_NAME="Prueba", GIT_COMMITTER_EMAIL="prueba@example.com", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(["git", "-C", d, *args], env=entorno, check=True, capture_output=True, text=True)


def _escribir(d, ruta, texto=""):
    p = os.path.join(d, ruta)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(texto)


@unittest.skipUnless(shutil.which("git") and shutil.which("tar"), "la publicación se arma con git y tar")
class PublicacionTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        _git(self.d, "init", "-q")
        for ruta in ("sentinel/core.py", "install.sh", "docs/a.png", ".github/workflows/x.yml", "packaging/release-key.asc"):
            _escribir(self.d, ruta, "versionado\n")
        _git(self.d, "add", "-A")
        _git(self.d, "commit", "-q", "-m", "inicial")
        # lo que hay en la carpeta de trabajo y NO está en git
        for ruta in ("documentacion/borrador.md", ".claude/scheduled_tasks.lock", "dist/viejo.deb",
                     "sentinel/__pycache__/core.pyc", "informe-local.md"):
            _escribir(self.d, ruta, "local\n")
        os.makedirs(os.path.join(self.d, "dist"), exist_ok=True)

    def _armar(self):
        subprocess.run(["bash", "-c", _bloque_tarball()], cwd=self.d, env=dict(os.environ, VER="9.9.9"), check=True, capture_output=True)
        with tarfile.open(os.path.join(self.d, "dist", "sentinel-9.9.9.tar.gz")) as t:
            return sorted(m.name for m in t.getmembers() if m.isfile())

    def test_el_tarball_lleva_solo_lo_versionado(self):
        self.assertEqual(self._armar(), ["sentinel-9.9.9/.github/workflows/x.yml", "sentinel-9.9.9/install.sh",
                                         "sentinel-9.9.9/packaging/release-key.asc", "sentinel-9.9.9/sentinel/core.py"])

    def test_un_cambio_sin_commit_no_entra(self):
        _escribir(self.d, "sentinel/core.py", "cambiado sin commit\n")
        self._armar()
        with tarfile.open(os.path.join(self.d, "dist", "sentinel-9.9.9.tar.gz")) as t:
            self.assertEqual(t.extractfile("sentinel-9.9.9/sentinel/core.py").read(), b"versionado\n")

    def test_la_clave_entra_porque_esta_en_git_y_no_la_de_la_carpeta_de_trabajo(self):
        _escribir(self.d, "packaging/release-key.asc", "otra, sin commit\n")
        self._armar()
        with tarfile.open(os.path.join(self.d, "dist", "sentinel-9.9.9.tar.gz")) as t:
            self.assertEqual(t.extractfile("sentinel-9.9.9/packaging/release-key.asc").read(), b"versionado\n")

    def test_se_niega_si_hay_cambios_sin_commit(self):
        """La comprobación previa de make-release.sh detiene la publicación si lo versionado tiene cambios sin commit."""
        orden = next(ln for ln in _lineas() if ln.startswith("git diff --quiet HEAD"))
        subprocess.run(["bash", "-c", orden], cwd=self.d, check=True, capture_output=True)       # limpio: sigue
        _escribir(self.d, "install.sh", "cambiado\n")
        r = subprocess.run(["bash", "-c", orden], cwd=self.d, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("sin commit", r.stdout)


if __name__ == "__main__":
    unittest.main()
