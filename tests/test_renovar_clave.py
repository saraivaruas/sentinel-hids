"""tools/renovar-clave.sh alarga la caducidad de una clave y cambia solo su bloque de release-key.asc. Se prueba con un GNUPGHOME temporal."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from sentinel import openpgp  # noqa: E402


@unittest.skipUnless(shutil.which("gpg"), "falta gpg")
class RenovarClaveTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        for sub in ("tools", "packaging", "sentinel"):
            os.makedirs(os.path.join(self.repo, sub))
        for nombre in ("crear-clave-de-publicacion.sh", "renovar-clave.sh"):
            shutil.copy(os.path.join(ROOT, "tools", nombre), os.path.join(self.repo, "tools"))
        shutil.copy(os.path.join(ROOT, "sentinel", "openpgp.py"), os.path.join(self.repo, "sentinel"))
        open(os.path.join(self.repo, "sentinel", "__init__.py"), "w").close()
        self.gnupg = os.path.join(self.d, "gnupg"); os.makedirs(self.gnupg); os.chmod(self.gnupg, 0o700)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", self.gnupg, "--kill", "all"], capture_output=True)
        falso = os.path.join(self.d, "bin"); os.makedirs(falso)
        with open(os.path.join(falso, "gpg"), "w") as f:
            f.write(f'#!/bin/sh\nexec "{shutil.which("gpg")}" --batch --no-tty --pinentry-mode loopback --passphrase "" "$@"\n')
        os.chmod(os.path.join(falso, "gpg"), 0o755)
        self.env = dict(os.environ, GNUPGHOME=self.gnupg, PATH=falso + os.pathsep + os.environ["PATH"])
        self.archivo = os.path.join(self.repo, "packaging", "release-key.asc")
        for correo in ("uno@example.cl", "dos@example.cl"):
            r = subprocess.run([os.path.join(self.repo, "tools", "crear-clave-de-publicacion.sh"), "Prueba", correo], env=self.env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stderr)

    def leer(self):
        with open(self.archivo, "rb") as f:
            return f.read()

    def claves(self):
        return {k["huella"].hex().upper(): k for k in openpgp.claves(self.leer())}

    def caducidades_gpg(self):
        out = subprocess.run(["gpg", "--show-keys", "--with-colons", self.archivo], env=self.env, capture_output=True, text=True).stdout
        res, ultima = {}, None
        for ln in out.splitlines():
            c = ln.split(":")
            if c[0] == "pub":
                ultima = c[6]
            elif c[0] == "fpr" and ultima is not None:
                res[c[9]] = int(ultima or 0); ultima = None
        return res

    def renovar(self, huella, *extra):
        return subprocess.run([os.path.join(self.repo, "tools", "renovar-clave.sh"), huella, *extra], env=self.env, capture_output=True, text=True, timeout=60)

    def test_renovar_una_clave_cambia_solo_su_bloque(self):
        antes = self.claves(); antes_gpg = self.caducidades_gpg()
        uno, dos = list(antes)
        texto_antes = self.leer().decode()
        bloque_dos = texto_antes[texto_antes.index("-----BEGIN", 10):]
        r = self.renovar(uno, "10y")
        self.assertEqual(r.returncode, 0, r.stderr)
        despues = self.claves(); despues_gpg = self.caducidades_gpg()
        self.assertEqual(list(despues), [uno, dos])                       # mismo orden
        self.assertGreater(despues[uno]["caduca"], antes[uno]["caduca"] + 5 * 365 * 86400)
        self.assertEqual(despues[dos]["caduca"], antes[dos]["caduca"])
        self.assertEqual(despues_gpg[dos], antes_gpg[dos])
        self.assertGreater(despues_gpg[uno], antes_gpg[uno] + 5 * 365 * 86400)
        self.assertEqual(despues[uno]["caduca"], despues_gpg[uno])
        self.assertTrue(self.leer().decode().endswith(bloque_dos))        # el bloque de la otra, intacto
        self.assertIn(time.strftime("%Y", time.gmtime(despues_gpg[uno])), r.stdout)
        self.assertIn("commit", r.stdout)

    def test_huella_ausente_no_cambia_nada_y_falla(self):
        antes = self.leer()
        r = self.renovar("A" * 40)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("no está", r.stderr)
        self.assertEqual(self.leer(), antes)


if __name__ == "__main__":
    unittest.main()
