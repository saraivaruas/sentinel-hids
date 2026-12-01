"""Lanzar a mano el flujo de paquetes no puede publicar el repositorio APT sin pedirlo."""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FlujoPaquetesTests(unittest.TestCase):
    def test_el_apt_solo_se_publica_con_una_version_o_pidiendolo(self):
        with open(os.path.join(ROOT, ".github", "workflows", "paquetes.yml"), encoding="utf-8") as f:
            texto = f.read()
        trabajo = texto[texto.index("  repo-apt:"):]
        condicion = next(ln.strip() for ln in trabajo.split("\n") if ln.strip().startswith("if:"))
        self.assertEqual(condicion, "if: github.event_name == 'release' || (github.event_name == 'workflow_dispatch' && inputs.publicar_apt)")
        self.assertIn("default: false", texto[texto.index("publicar_apt:"):texto.index("permissions:")])


if __name__ == "__main__":
    unittest.main()
