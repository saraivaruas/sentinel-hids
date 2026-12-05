"""Ninguna clave privada vive en GitHub: la CI no firma ni publica el repositorio APT, y el .pkg de Mac usa la clave pública versionada."""
import glob
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _flujos():
    for ruta in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.yml"))):
        with open(ruta, encoding="utf-8") as f:
            yield os.path.basename(ruta), f.read()


class FlujoPaquetesTests(unittest.TestCase):
    def test_ningun_flujo_usa_secretos_de_firma(self):
        for nombre, texto in _flujos():
            for prohibido in ("APT_GPG_PRIVATE_KEY", "APT_GPG_PASSPHRASE", "gpg --import", "gpg --batch --import", "export-secret-keys"):
                self.assertNotIn(prohibido, texto, f"{nombre} usa {prohibido}")

    def test_la_ci_no_publica_el_repositorio_apt(self):
        for nombre, texto in _flujos():
            self.assertNotIn("repo-apt", texto, nombre); self.assertNotIn("gh-pages", texto.replace("tools/publicar-apt.sh", ""), nombre)
            self.assertNotIn("publicar_apt", texto, nombre); self.assertNotIn("contents: write", texto, nombre)

    def test_el_pkg_de_mac_usa_la_clave_versionada(self):
        flujos = dict(_flujos())
        texto = flujos["paquetes.yml"]
        trabajo = texto[texto.index("  pkg-mac:"):]
        self.assertNotIn("download-artifact", trabajo); self.assertNotIn("secrets.", trabajo)
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "packaging", "release-key.asc")))


if __name__ == "__main__":
    unittest.main()
