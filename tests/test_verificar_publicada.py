"""tests/firma/verificar_publicada.py: acepta una publicación bien firmada y rechaza SHA256SUMS alterado, con una clave de prueba."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import requiere_gpg
from test_sigcheck import firmar, nueva_clave

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "firma", "verificar_publicada.py")
SUMS = b"abc123  sentinel_2.2.0_all.deb\ndef456  sentinel-2.2.0.tar.gz\n"


@requiere_gpg
class VerificarPublicadaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        cls.h1, cls.h2 = os.path.join(cls.d, "a"), os.path.join(cls.d, "b")
        os.makedirs(cls.h1); os.makedirs(cls.h2)
        cls.fpr1, pub1 = nueva_clave(cls.h1, "autor@example.cl")
        cls.fpr2, _ = nueva_clave(cls.h2, "intruso@example.cl")
        cls.clave = os.path.join(cls.d, "clave.asc")
        with open(cls.clave, "wb") as f:
            f.write(pub1)
        cls.firma = firmar(cls.h1, cls.fpr1, SUMS)
        cls.firma_ajena = firmar(cls.h2, cls.fpr2, SUMS)

    @classmethod
    def tearDownClass(cls):
        for h in (cls.h1, cls.h2):
            subprocess.run(["gpgconf", "--homedir", h, "--kill", "all"], capture_output=True)
        shutil.rmtree(cls.d, ignore_errors=True)

    def publicacion(self, sums, firma):
        carpeta = tempfile.mkdtemp(dir=self.d)
        with open(os.path.join(carpeta, "SHA256SUMS"), "wb") as f:
            f.write(sums)
        with open(os.path.join(carpeta, "SHA256SUMS.asc"), "wb") as f:
            f.write(firma)
        return carpeta

    def ejecutar(self, carpeta):
        return subprocess.run([sys.executable, "-I", SCRIPT, carpeta, "--clave", self.clave], capture_output=True, text=True, timeout=120)

    def test_acepta_la_publicacion_bien_firmada_por_las_dos_vias(self):
        r = self.ejecutar(self.publicacion(SUMS, self.firma))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("gpg: firma de la publicación aceptada", r.stdout)
        self.assertIn("verificador propio de Sentinel: firma de la publicación aceptada", r.stdout)
        self.assertEqual(r.stdout.count("rechazado"), 2)          # el SHA256SUMS alterado, por las dos vías

    def test_rechaza_si_la_firma_no_corresponde_al_archivo(self):
        r = self.ejecutar(self.publicacion(SUMS[:-1] + b"x", self.firma))        # SHA256SUMS alterado, con la firma original
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("rechaza la firma", r.stderr)

    def test_rechaza_la_firma_de_otra_clave(self):
        r = self.ejecutar(self.publicacion(SUMS, self.firma_ajena))
        self.assertEqual(r.returncode, 1, r.stdout)

    def test_sin_archivos_sale_con_error_claro(self):
        r = self.ejecutar(tempfile.mkdtemp(dir=self.d))
        self.assertEqual(r.returncode, 2)
        self.assertIn("No se pudo leer", r.stderr)


class TrabajoDeLaCITests(unittest.TestCase):
    def test_el_trabajo_baja_la_publicacion_y_ejecuta_el_script(self):
        with open(os.path.join(ROOT, ".github", "workflows", "tests.yml"), encoding="utf-8") as f:
            texto = f.read()
        trabajo = texto[texto.index("  firma-publicada:\n"):texto.index("  shell-mac:\n")]
        for pieza in ("Firma real de la última publicación", "ubuntu-24.04", "GH_TOKEN: ${{ github.token }}", "gh release view --json tagName",
                      "gh release download", "--pattern 'SHA256SUMS*'", "tests/firma/verificar_publicada.py"):
            self.assertIn(pieza, trabajo)


if __name__ == "__main__":
    unittest.main()
