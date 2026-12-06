"""Todos los scripts de shell pasan shellcheck sin ningún aviso (con la configuración de .shellcheckrc) y su sintaxis es válida.

Los scripts se encuentran por su primera línea (#!… sh o bash), así que uno nuevo no puede quedar fuera. Sin shellcheck instalado
la prueba se salta, salvo con SENTINEL_EXIGIR_SHELLCHECK=1 (la CI lo instala y lo exige): ahí falla."""
import os
import shutil
import subprocess
import sys
import unittest

from test_scripts_bash_mac import ROOT, scripts_de_shell


class ShellcheckTests(unittest.TestCase):
    def test_todos_los_scripts_pasan_shellcheck_sin_avisos(self):
        sc = shutil.which("shellcheck")
        if not sc:
            if os.environ.get("SENTINEL_EXIGIR_SHELLCHECK") == "1":
                self.fail("falta shellcheck y SENTINEL_EXIGIR_SHELLCHECK=1 lo exige")
            self.skipTest("shellcheck no está instalado")
        scripts = sorted(os.path.relpath(r, ROOT) for r in scripts_de_shell())
        r = subprocess.run([sc, "-f", "gcc", *scripts], cwd=ROOT, capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, 0, "shellcheck encontró avisos:\n" + r.stdout + r.stderr)

    def test_la_sintaxis_de_cada_script(self):
        # en macOS, con el bash del sistema (3.2), que es con el que corren allí los instaladores
        bash = "/bin/bash" if sys.platform == "darwin" else (shutil.which("bash") or "/bin/bash")
        for ruta in scripts_de_shell():
            with open(ruta, "rb") as f:
                primera = f.readline()
            interprete = bash if b"bash" in primera else "/bin/sh"
            r = subprocess.run([interprete, "-n", ruta], capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, f"{os.path.relpath(ruta, ROOT)} ({interprete}): {r.stderr}")


if __name__ == "__main__":
    unittest.main()
