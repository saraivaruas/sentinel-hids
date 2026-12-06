"""La CI prueba Sentinel en todos los sistemas y versiones de Python que dice aceptar (D.4).

Se lee .github/workflows/tests.yml como texto (y con PyYAML si está instalado) para que nadie quite un sistema sin darse cuenta."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FLUJO = os.path.join(ROOT, ".github", "workflows", "tests.yml")


def texto():
    with open(FLUJO, encoding="utf-8") as f:
        return f.read()


def trabajo(nombre):
    """El bloque de un trabajo de tests.yml: desde «  nombre:» hasta el siguiente trabajo (otra clave con dos espacios de sangría)."""
    lineas = texto().splitlines()
    i = lineas.index(f"  {nombre}:")
    fin = next((j for j in range(i + 1, len(lineas)) if re.match(r"  [A-Za-z0-9_-]+:$", lineas[j])), len(lineas))
    return "\n".join(lineas[i:fin])


class SistemasDeLaCITests(unittest.TestCase):
    def test_python_de_3_8_a_3_14_en_ubuntu(self):
        t = trabajo("tests")
        self.assertIn('python: ["3.8", "3.10", "3.12"]', t)
        for v in ("3.13", "3.14"):
            self.assertIn(f'python: "{v}"', t)

    def test_fedora_con_su_python_y_un_usuario_normal(self):
        t = trabajo("fedora")
        self.assertIn("container: fedora:latest", t)
        self.assertIn("dnf install", t)
        self.assertNotIn("continue-on-error", t)
        self.assertIn("SENTINEL_EXIGIR_GPG=1", t)
        self.assertIn("su prueba -c", t)                  # no como root: como en Ubuntu, las pruebas no deben correr con permisos de administrador
        self.assertIn("unittest discover", t)
        # las dependencias se instalan antes de bajar el código (sin git, actions/checkout no deja un repositorio y hay pruebas que lo usan)
        self.assertLess(t.index("dnf install"), t.index("actions/checkout"))
        self.assertIn(" git ", t[t.index("dnf install"):t.index("actions/checkout")])

    def test_macos_bloquea_como_los_demas(self):
        # antes era informativo («continue-on-error»): el flujo salía bien aunque fallaran las pruebas en macOS
        for nombre in ("macos", "shell-mac"):
            self.assertNotIn("continue-on-error", trabajo(nombre))
        self.assertIn("os: [macos-26, macos-26-intel, macos-15, macos-15-intel]", trabajo("macos"))

    def test_el_yaml_es_valido(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML no está instalado")
        d = yaml.safe_load(texto())
        incluidos = {(x["os"], x["python"]) for x in d["jobs"]["tests"]["strategy"]["matrix"]["include"]}
        self.assertEqual(incluidos, {("ubuntu-24.04", "3.13"), ("ubuntu-24.04", "3.14")})


if __name__ == "__main__":
    unittest.main()
