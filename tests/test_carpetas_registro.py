"""El usuario sin privilegios de los señuelos tiene que poder llegar a su carpeta, sin poder ver nada más."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CarpetaDeRegistrosTests(unittest.TestCase):
    def test_los_instaladores_dejan_pasar_hasta_la_carpeta_de_los_senuelos(self):
        for archivo, linea in (("install.sh", "-m 751 -o root -g adm /var/log/sentinel"), ("packaging/debian/postinst", "chmod 751 /var/log/sentinel"), ("install-mac.sh", "chmod 751 /var/log/sentinel")):
            with open(os.path.join(ROOT, archivo), encoding="utf-8") as f:
                self.assertIn(linea, f.read(), archivo)


if __name__ == "__main__":
    unittest.main()
