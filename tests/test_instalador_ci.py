"""La CI prueba install.sh en distribuciones que no son Ubuntu ni Debian: el script y el trabajo que lo corre tienen que existir y ser coherentes."""
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "instalador", "probar.sh")


class InstaladorCITests(unittest.TestCase):
    def test_el_script_es_ejecutable_y_su_sintaxis_es_valida(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)

    def test_el_script_comprueba_lo_acordado(self):
        with open(SCRIPT, encoding="utf-8") as f:
            texto = f.read()
        for pieza in ("./install.sh --si", "/opt/sentinel/sentinel/core.py", "/usr/local/bin/sentinel", "getent group adm", "640 adm", "sentinel requisitos --json",
                      "</dev/null", "EPEL", "pacman -Sy", "SENTINEL_SIN_ADM", "groupdel adm"):
            self.assertIn(pieza, texto)

    def test_el_trabajo_de_la_ci_cubre_las_distribuciones_y_no_corta_a_las_demas(self):
        with open(os.path.join(ROOT, ".github", "workflows", "paquetes.yml"), encoding="utf-8") as f:
            texto = f.read()
        trabajo = texto[texto.index("  instalador:\n"):texto.index("  appstream:\n")]
        self.assertIn("Instalar con install.sh (${{ matrix.imagen }})", trabajo)
        self.assertIn("fail-fast: false", trabajo)
        for imagen in ("fedora:latest", "rockylinux:9", "archlinux:latest", "opensuse/tumbleweed", "debian:12"):
            self.assertIn(imagen, trabajo)
        self.assertNotIn("opensuse/leap", trabajo.replace("Leap", ""))        # Leap trae Python 3.6: no alcanza
        self.assertIn('-v "$PWD:/src:ro"', trabajo); self.assertIn("bash /src/tests/instalador/probar.sh", trabajo)


if __name__ == "__main__":
    unittest.main()
