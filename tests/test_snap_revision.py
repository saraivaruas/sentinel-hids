"""El snap revisa el latido del monitor cada 30 minutos y pone topes de tiempo a sus tareas programadas (comprobaciones de texto, sin PyYAML)."""
import os
import re
import unittest

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def app(nombre: str) -> dict:
    """Las líneas «clave: valor» de una app de snap/snapcraft.yaml."""
    with open(os.path.join(RAIZ, "snap", "snapcraft.yaml"), encoding="utf-8") as f:
        txt = f.read()
    m = re.search(r"^  " + re.escape(nombre) + r":\n((?:    .*\n)+)", txt, re.M)
    assert m, f"falta la app {nombre}"
    return dict(re.findall(r"^    ([\w-]+): (.*?)\s*$", m.group(1), re.M))


class SnapRevisionTests(unittest.TestCase):
    def test_la_app_revision_vigila_el_latido_cada_30_minutos(self):
        a = app("revision")
        self.assertEqual(a["command"], "bin/sentinel-snap scan --watchdog")
        self.assertEqual(a["daemon"], "oneshot")
        self.assertEqual(a["timer"], "00:00-24:00/48")           # 48 veces al día
        self.assertEqual(a["start-timeout"], "25m")

    def test_el_informe_tiene_su_tope(self):
        a = app("informe")
        self.assertEqual(a["command"], "bin/sentinel-snap equipo --programado")
        self.assertEqual(a["start-timeout"], "15m")

    def test_los_readme_lo_cuentan(self):
        for nombre, frase in (("README.md", "cada 30 minutos que el monitor siga latiendo"), ("README.en.md", "every 30 minutes that the monitor is still beating")):
            with open(os.path.join(RAIZ, nombre), encoding="utf-8") as f:
                self.assertIn(frase, f.read(), nombre)


if __name__ == "__main__":
    unittest.main()
