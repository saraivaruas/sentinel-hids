"""El archivo que se publica no puede llevarse carpetas de trabajo del equipo donde se arma."""
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipUnless(shutil.which("tar") and "GNU tar" in subprocess.run(["tar", "--version"], capture_output=True, text=True).stdout, "la publicación se arma con GNU tar")
class PublicacionTests(unittest.TestCase):
    def test_el_tarball_no_lleva_carpetas_locales_y_si_la_clave(self):
        with open(os.path.join(ROOT, "packaging", "make-release.sh"), encoding="utf-8") as f:
            orden = next(ln for ln in f.read().splitlines() if ln.startswith("tar "))
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for ruta in ("sentinel/core.py", "packaging/release-key.asc", ".claude/scheduled_tasks.lock", ".git/HEAD", "dist/viejo.deb", "docs/a.png", "sentinel/__pycache__/core.pyc"):
            p = os.path.join(d, ruta); os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").close()
        subprocess.run(["bash", "-c", orden], cwd=d, env=dict(os.environ, VER="9.9.9"), check=True, capture_output=True)
        with tarfile.open(os.path.join(d, "dist", "sentinel-9.9.9.tar.gz")) as t:
            archivos = sorted(m.name for m in t.getmembers() if m.isfile())
        self.assertEqual(archivos, ["sentinel-9.9.9/packaging/release-key.asc", "sentinel-9.9.9/sentinel/core.py"])


if __name__ == "__main__":
    unittest.main()
