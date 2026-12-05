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


def _bloque_claves() -> str:
    """Las órdenes que comparan la clave de firma con la de la publicación anterior (entre las marcas «claves: inicio» y «claves: fin»)."""
    ls = _lineas()
    i = next(n for n, ln in enumerate(ls) if ln.startswith("# --- claves: inicio"))
    j = next(n for n, ln in enumerate(ls) if ln.startswith("# --- claves: fin"))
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


@unittest.skipUnless(shutil.which("git") and shutil.which("python3"), "la publicación se arma con git y python3")
class ClaveDeFirmaTests(unittest.TestCase):
    """make-release.sh no deja publicar una versión cuya clave de firma los equipos ya instalados rechazarían."""

    def setUp(self):
        from test_sigcheck import clave_a_mano, _firma_v4
        from sentinel import openpgp
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.vieja, self.nueva = clave_a_mano(b"v" * 32, "vieja@example.cl"), clave_a_mano(b"n" * 32, "nueva@example.cl")
        prefijo = openpgp._dato_clave(self.nueva["cuerpo"]) + openpgp._dato_usuario(self.nueva["uid"])
        self.certificada = self.nueva["paquetes"] + _firma_v4(self.vieja["semilla"], self.vieja["huella"], 0x13, prefijo, self.nueva["creada"] + 50)
        self.clave_a_mano, self._firma_v4 = clave_a_mano, _firma_v4
        _git(self.d, "init", "-q")

    def publicar(self, clave: bytes, etiqueta: str = ""):
        _escribir(self.d, "packaging/release-key.asc", "")
        with open(os.path.join(self.d, "packaging", "release-key.asc"), "wb") as f:
            f.write(clave)
        _git(self.d, "add", "-A"); _git(self.d, "commit", "-q", "--allow-empty", "-m", "cambio " + etiqueta)
        if etiqueta:
            _git(self.d, "tag", etiqueta)

    def correr(self, ver="1.1.0"):
        return subprocess.run(["bash", "-c", _bloque_claves()], cwd=self.d, env=dict(os.environ, VER=ver, AQUI=ROOT), capture_output=True, text=True)

    def test_clave_nueva_sin_certificar_detiene_la_publicacion(self):
        self.publicar(self.vieja["armada"], "v1.0.0")
        self.publicar(self.vieja["armada"] + self.nueva["armada"])
        r = self.correr()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("RECHAZARÍAN", r.stdout); self.assertIn("v1.0.0", r.stdout); self.assertIn("--quick-sign-key", r.stdout); self.assertIn("no viene certificada", r.stdout)

    def test_clave_nueva_certificada_deja_seguir(self):
        from test_sigcheck import armar
        self.publicar(self.vieja["armada"], "v1.0.0")
        self.publicar(self.vieja["armada"] + armar(self.certificada))
        r = self.correr(); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_la_misma_clave_o_sin_etiqueta_anterior_no_se_compara(self):
        self.publicar(self.vieja["armada"] + self.nueva["armada"])                          # sin etiquetas: no hay con qué comparar
        self.assertEqual(self.correr().returncode, 0)
        self.publicar(self.vieja["armada"], "v1.0.0")
        self.publicar(self.vieja["armada"])
        self.assertEqual(self.correr().returncode, 0)

    def test_la_etiqueta_de_esta_misma_version_no_cuenta_como_anterior(self):
        self.publicar(self.vieja["armada"], "v1.0.0")
        self.publicar(self.vieja["armada"] + self.nueva["armada"], "v1.1.0")                # ya etiquetada: se compara con la 1.0.0, no consigo misma
        self.assertEqual(self.correr("1.1.0").returncode, 1)
        self.assertEqual(self.correr("1.2.0").returncode, 0)                                # para la 1.2.0 la anterior es la 1.1.0, que ya traía las dos

    def test_avisa_sin_detenerse_si_la_clave_caduca_en_menos_de_un_ano(self):
        import time
        ahora = int(time.time())
        corta = self.clave_a_mano(b"c" * 32, "corta@example.cl", creada=ahora - 1000, dura_clave=100 * 86400)
        larga = self.clave_a_mano(b"l" * 32, "larga@example.cl", creada=ahora - 1000, dura_clave=800 * 86400)
        self.publicar(corta["armada"], "v1.0.0")
        self.publicar(corta["armada"])
        r = self.correr(); self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("AVISO", r.stderr); self.assertIn("tools/renovar-clave.sh " + corta["huella"].hex().upper(), r.stderr)
        self.publicar(larga["armada"], "v1.1.0")
        self.publicar(larga["armada"])
        r = self.correr("1.2.0"); self.assertNotIn("AVISO", r.stderr)


if __name__ == "__main__":
    unittest.main()
