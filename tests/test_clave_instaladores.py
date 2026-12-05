"""Los instaladores no pueden dejar el equipo sin la clave pública: sin ella se aceptan actualizaciones sin firma."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALADORES = (("install.sh", 'paso "2/8'), ("install-mac.sh", 'paso "1/5'))


class ClaveInstaladoresTests(unittest.TestCase):
    def instalar(self, script, inicio, instalada=None, incluida=None):
        """Ejecuta de verdad, en una carpeta temporal, el paso del instalador que reemplaza el programa."""
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        dest, aqui, guardado = (os.path.join(d, n) for n in ("opt", "src", "guardado"))
        for c in ("sentinel", "bin", "yara", "packaging"):
            os.makedirs(os.path.join(aqui, c))
        for f in ("README.md", "uninstall-mac.sh"):
            open(os.path.join(aqui, f), "w").close()
        os.makedirs(guardado); os.makedirs(dest)
        for ruta, texto in ((os.path.join(dest, "release-key.asc"), instalada), (os.path.join(aqui, "packaging", "release-key.asc"), incluida)):
            if texto:
                with open(ruta, "w") as f:
                    f.write(texto)
        with open(os.path.join(ROOT, script), encoding="utf-8") as f:
            lineas = f.read().split("\n")
        i = next(n for n, l in enumerate(lineas) if l.startswith(inicio))
        j = next(n for n, l in enumerate(lineas) if n > i and l.startswith('do_ ln -sf "$DEST/bin/sentinel"'))
        previo = 'set -euo pipefail; DRY=0; TMPPY=""; PY=python3; do_() { "$@"; }; paso() { :; }; chown() { :; }\nmkdir() { for a in "$@"; do case "$a" in -p|/usr/local/bin) ;; *) command mkdir -p "$a";; esac; done; }\n'
        r = subprocess.run(["bash", "-c", previo + "\n".join(lineas[i:j])], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, DEST=dest, AQUI=aqui, GUARDADO=guardado))
        self.assertEqual(r.returncode, 0, r.stderr)
        clave = os.path.join(dest, "release-key.asc")
        if not os.path.exists(clave):
            return None
        with open(clave) as f:
            return f.read()

    def test_manda_la_clave_del_codigo_que_se_instala(self):
        """Para poder cambiar de clave: se instala la que trae el código nuevo, como hace dpkg con el .deb."""
        for script, inicio in INSTALADORES:
            self.assertEqual(self.instalar(script, inicio, instalada="vieja", incluida="nueva"), "nueva", script)

    def test_si_el_codigo_no_trae_clave_se_conserva_la_instalada(self):
        for script, inicio in INSTALADORES:
            self.assertEqual(self.instalar(script, inicio, instalada="mia"), "mia", script)

    def test_una_instalacion_nueva_pone_la_incluida(self):
        for script, inicio in INSTALADORES:
            self.assertEqual(self.instalar(script, inicio, incluida="publicada"), "publicada", script)

    def test_sin_ninguna_clave_instala_igual(self):
        for script, inicio in INSTALADORES:
            self.assertIsNone(self.instalar(script, inicio), script)


if __name__ == "__main__":
    unittest.main()
