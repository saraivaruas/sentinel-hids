import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAC = os.path.join(ROOT, "packaging", "macos")


class PaqueteMacTests(unittest.TestCase):
    def leer(self, nombre):
        with open(os.path.join(MAC, nombre), encoding="utf-8") as f:
            return f.read()

    def test_los_scripts_son_ejecutables_y_sin_errores_de_sintaxis(self):
        for n in ("build-pkg.sh", "postinstall"):
            p = os.path.join(MAC, n)
            self.assertTrue(os.access(p, os.X_OK), n)
            self.assertEqual(subprocess.run(["bash", "-n", p], capture_output=True).returncode, 0, n)

    def test_el_paquete_lleva_todo_lo_que_usa_el_instalador(self):
        build = self.leer("build-pkg.sh")
        for pieza in ("sentinel", "bin", "yara", "packaging", "README.md", "install-mac.sh", "uninstall-mac.sh"):
            self.assertIn(f'"$AQUI/{pieza}"', build, pieza)
        self.assertIn("sentinel-src/install-mac.sh", self.leer("postinstall"))

    def test_sin_la_clave_de_firma_no_se_genera_el_paquete(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        for carpeta in ("packaging/macos", "sentinel", "bin"):
            os.makedirs(os.path.join(d, carpeta))
        shutil.copy(os.path.join(MAC, "build-pkg.sh"), os.path.join(d, "packaging", "macos"))
        with open(os.path.join(d, "sentinel", "core.py"), "w") as f:
            f.write('VERSION = "9.9.9"\n')
        falso = os.path.join(d, "bin", "uname")                      # el script solo corre en macOS
        with open(falso, "w") as f:
            f.write("#!/bin/sh\necho Darwin\n")
        os.chmod(falso, 0o755)

        def generar(**extra):
            entorno = dict(os.environ, PATH=os.path.join(d, "bin") + os.pathsep + os.environ["PATH"], **extra)
            return subprocess.run(["bash", os.path.join(d, "packaging", "macos", "build-pkg.sh")], capture_output=True, text=True, env=entorno, timeout=30)

        r = generar(SENTINEL_SIN_CLAVE="")
        self.assertEqual(r.returncode, 1); self.assertIn("release-key.asc", r.stderr); self.assertFalse(os.path.exists(os.path.join(d, "dist")))
        self.assertNotIn("release-key.asc", generar(SENTINEL_SIN_CLAVE="1").stderr)      # pasa la comprobación (aquí falla después, por faltar el resto)
        open(os.path.join(d, "packaging", "release-key.asc"), "w").close()
        self.assertNotIn("release-key.asc", generar(SENTINEL_SIN_CLAVE="").stderr)

    def test_python_fijado_con_huella_para_los_dos_procesadores(self):
        filas = [ln.split() for ln in self.leer("python-runtime.txt").splitlines() if ln.strip() and not ln.startswith("#")]
        self.assertEqual(sorted(f[0] for f in filas), ["arm64", "x86_64"])
        for arq, huella, url in filas:
            self.assertRegex(huella, r"^[0-9a-f]{64}$")
            self.assertTrue(url.startswith("https://github.com/astral-sh/python-build-standalone/releases/download/"), url)
            self.assertIn({"arm64": "aarch64-apple-darwin", "x86_64": "x86_64-apple-darwin"}[arq], url)
        build = self.leer("build-pkg.sh")
        self.assertLess(build.index("shasum -a 256 -c"), build.index('cp "$archivo"'))        # primero se comprueba, luego se incluye


if __name__ == "__main__":
    unittest.main()
