"""Actualizar con los instaladores no puede dar por buenos cambios ajenos ni quedarse a medias por el PIN."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASOS = (("install.sh", 'paso "6/8', 'paso "7/8'), ("install-mac.sh", 'paso "4/5', 'paso "5/5'))


class ReferenciaInstaladoresTests(unittest.TestCase):
    def correr(self, script, inicio, fin, hay_referencia, salida=0):
        """Ejecuta de verdad el paso de la referencia con un «sentinel» falso que anota lo que le piden."""
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        dest = os.path.join(d, "opt"); os.makedirs(os.path.join(dest, "bin"))
        ref, falso, anotado = os.path.join(d, "fim_baseline.json"), os.path.join(dest, "bin", "sentinel"), os.path.join(d, "ordenes")
        if hay_referencia:
            open(ref, "w").close()
        with open(falso, "w") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {anotado}\nexit {salida}\n')
        os.chmod(falso, 0o755)
        with open(os.path.join(ROOT, script), encoding="utf-8") as f:
            texto = f.read()
        paso = texto[texto.index(inicio):texto.index(fin)].replace("/var/lib/sentinel/fim_baseline.json", ref).replace("/etc/sentinel", os.path.join(d, "etc-sentinel")).replace("/usr/local/bin/sentinel baseline", falso + " baseline").replace("/usr/local/bin/sentinel pin", falso + " pin")
        # jamás el Sentinel instalado en el equipo donde corren las pruebas: si queda una orden sin sustituir, no se ejecuta nada
        self.assertIsNone(re.search(r"(?m)^\s*(?:do_\s+)?(?:timeout \d+\s+)?/(?:usr|opt)/\S*sentinel\s", paso), "quedó una orden que usaría el programa instalado")
        r = subprocess.run(["bash", "-c", 'set -euo pipefail; DRY=0; PY=python3; do_() { "$@"; }; paso() { :; }\n' + paso + "\necho SIGUIO"], capture_output=True, text=True, env=dict(os.environ, DEST=dest), timeout=60)
        with open(anotado) as f:
            return r, dest, next(ln for ln in f.read().split("\n") if ln.startswith("baseline")).split()

    def test_al_actualizar_solo_se_aceptan_los_archivos_propios(self):
        for script, inicio, fin in PASOS:
            r, dest, orden = self.correr(script, inicio, fin, True)
            self.assertEqual(r.returncode, 0, r.stderr); self.assertEqual(orden[:3], ["baseline", "accept", dest], script)
            self.assertTrue(all("sentinel" in p or p == dest for p in orden[2:]), orden)

    def test_el_instalador_reinicia_el_vigilante_que_ya_corria(self):
        with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
            texto = f.read()
        self.assertLess(texto.index("enable --now sentinel-monitor.service"), texto.index("try-restart sentinel-monitor.service"))
        self.assertLess(texto.index("sentinel pin autorizar"), texto.index("try-restart sentinel-monitor.service"))

    def test_en_una_instalacion_nueva_se_crea(self):
        for script, inicio, fin in PASOS:
            self.assertEqual(self.correr(script, inicio, fin, False)[2], ["baseline", "init"], script)

    def test_sin_el_pin_la_instalacion_termina(self):
        for paso in PASOS:
            r, _, _ = self.correr(*paso, True, salida=2)
            self.assertEqual(r.returncode, 0, r.stderr); self.assertIn("Aviso", r.stdout); self.assertIn("SIGUIO", r.stdout)


if __name__ == "__main__":
    unittest.main()
