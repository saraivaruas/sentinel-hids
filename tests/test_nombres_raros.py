"""Cualquiera puede crear un archivo o un proceso cuyo nombre no sea UTF-8: Sentinel tiene que seguir vigilando y avisando."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import cli, fim, hostcheck, monitor

RARO = os.fsdecode(b"x\xff")


@unittest.skipUnless(sys.platform.startswith("linux"), "macOS no admite nombres que no sean UTF-8")
class NombresRarosTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def crear(self, nombre, texto="x"):
        p = os.path.join(self.e.tree, nombre)
        with open(p, "w") as f:
            f.write(texto)
        return p

    def test_un_aviso_con_ese_nombre_no_rompe_los_siguientes(self):
        self.assertIsNotNone(self.e.alerter.emit("high", "fim", "added", f"{RARO}: nuevo", key=f"k:{RARO}", path=RARO, lista=[RARO]))
        self.assertIsNotNone(self.e.alerter.emit("high", "host", "otro", "aviso posterior"))
        msgs = [x["msg"] for x in self.e.events()]
        self.assertEqual(len(msgs), 2); self.assertIn("udcff", msgs[0])

    def test_la_revision_de_integridad_lo_registra_y_lo_recuerda(self):
        vigia = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)
        vigia.init()
        ruta = self.crear(RARO + ".php")
        hallados = vigia.scan()
        self.assertIn(ruta, [h["path"] for h in hallados])
        vigia.accept([ruta])
        self.assertIn(ruta, vigia.load()["files"])                    # se guarda y se vuelve a leer idéntico

    def test_la_salida_de_un_comando_no_se_rompe(self):
        rc, out = core.run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'/tmp/x\\xff\\n')"])
        self.assertEqual((rc, out.strip()), (0, "/tmp/" + RARO))

    def test_un_proceso_con_ese_nombre_no_detiene_las_revisiones(self):
        d = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, d, True)
        programa = os.path.join(os.fsencode(d), b"x\xff")
        shutil.copy(shutil.which("sleep"), programa); os.chmod(programa, 0o755)
        p = subprocess.Popen([programa, "30"]); self.addCleanup(p.wait); self.addCleanup(p.kill)
        time.sleep(0.2)
        host = hostcheck.HostCheck(self.e.cfg, self.e.alerter, self.e.allow)
        host.run()
        for x in self.e.events():
            json.dumps(x, ensure_ascii=False).encode()

    def test_la_vigilancia_en_vivo_sigue_leyendo(self):
        m = monitor.Monitor.__new__(monitor.Monitor)
        m.procs, vistos = [], []
        m.q = mock.Mock(put=vistos.append)
        real = subprocess.Popen

        def falso(cmd, **k):
            return real([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'/w/x\\xff\\n/w/b\\n')"], **k)

        with mock.patch.object(monitor.subprocess, "Popen", falso):
            m._lanzar_inotify(["/w"], lambda ruta: True).fin.wait(10)
        self.assertEqual(vistos, ["/w/" + RARO, "/w/b"])
        self.assertEqual(m.procs, [])                       # al terminar se retira de la lista

    def test_imprimirlo_en_la_terminal_no_falla(self):
        salida = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        with redirect_stdout(salida), mock.patch.object(cli, "cmd_events", lambda a: print(RARO) or 0):
            self.assertEqual(cli.main(["events"]), 0)


if __name__ == "__main__":
    unittest.main()
