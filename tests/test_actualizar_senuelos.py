"""Actualizar no puede apagar los señuelos que el usuario encendió; solo los que dejaron encendidos las versiones antiguas."""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bloque(archivo, inicio, fin):
    with open(os.path.join(ROOT, archivo), encoding="utf-8") as f:
        texto = f.read()
    i = texto.index(inicio)
    return texto[i:texto.index(fin, i) + len(fin)]


class SenuelosAlActualizarTests(unittest.TestCase):
    def ordenes(self, guion, *args, **env):
        previo = 'set -eu; DRY=0; HAY_SYSTEMD=1; do_() { "$@"; }; paso() { :; }; systemctl() { echo "ORDEN $*"; }\n'
        r = subprocess.run(["sh" if "dpkg" in guion else "bash", "-c", previo + guion, "x", *args], capture_output=True, text=True, env=dict(os.environ, **env), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        return [ln[6:] for ln in r.stdout.splitlines() if ln.startswith("ORDEN ")]

    @unittest.skipUnless(shutil.which("dpkg"), "falta dpkg")
    def test_paquete(self):
        guion = bloque("packaging/debian/postinst", 'if [ -n "${2:-}" ] && dpkg', "    fi\n")
        self.assertEqual(self.ordenes(guion, "configure", "2.12.4"), ["try-restart sentinel-honeypot.service"])
        for anterior in (("configure",), ("configure", "2.1.1")):
            self.assertEqual(self.ordenes(guion, *anterior), ["disable --now sentinel-honeypot.service"], anterior)

    @unittest.skipUnless(shutil.which("sort") and "-V" in subprocess.run(["sort", "--help"], capture_output=True, text=True).stdout, "falta sort -V")
    def test_instalador(self):
        guion = bloque("install.sh", 'if [ -n "$ANTERIOR" ]', "\nfi\n")
        for anterior, orden in (("2.2.0", "try-restart"), ("2.12.4", "try-restart"), ("2.1.1", "disable --now"), ("", "disable --now")):
            self.assertEqual(self.ordenes(guion, ANTERIOR=anterior), [f"{orden} sentinel-honeypot.service"], anterior)

    def test_la_version_instalada_se_lee_antes_de_borrarla(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            texto = f.read()
        self.assertLess(texto.index('ANTERIOR="$(sed'), texto.index('do_ mv "$DEST" "$DEST.viejo"'))      # antes de apartar la carpeta actual


if __name__ == "__main__":
    unittest.main()
