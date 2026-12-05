import os
import unittest
from unittest import mock

from helpers import Env
from sentinel import cli, fim


class AceptarSoloLoListadoTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)
        self.e.write("sitio/index.php", "<?php ?>")
        self.f.init()

    def test_una_carpeta_se_acepta_sin_lo_que_tiene_dentro(self):
        carpeta = os.path.join(self.e.tree, "sitio", "nueva")
        os.makedirs(carpeta)
        malo = self.e.write("sitio/nueva/thumb.php", "<?php eval($_POST['x']); ?>")
        self.f.accept([carpeta], exacto=True)
        files = self.f.load()["files"]
        self.assertIn(carpeta, files)
        self.assertNotIn(malo, files)                               # lo de dentro sigue pendiente
        self.assertEqual([r["path"] for r in self.f.scan() if r["path"] == malo], [malo])

    def test_sin_exacto_se_acepta_todo_lo_de_dentro(self):
        carpeta = os.path.join(self.e.tree, "sitio", "nueva")
        os.makedirs(carpeta)
        dentro = self.e.write("sitio/nueva/a.txt", "a")
        self.f.accept([carpeta])
        self.assertIn(dentro, self.f.load()["files"])

    def test_exacto_borra_solo_la_ruta_eliminada_no_lo_que_cuelga_de_ella(self):
        a = self.e.write("sitio/a.txt", "a"); b = self.e.write("sitio/b.txt", "b")
        self.f.accept([os.path.join(self.e.tree, "sitio")])
        os.remove(a); os.remove(b)
        self.f.accept([a], exacto=True)
        files = self.f.load()["files"]
        self.assertNotIn(a, files)
        self.assertIn(b, files)

    def test_la_linea_de_comandos_acepta_solo(self):
        vistos = []

        def cmd_baseline(a):
            vistos.append(a); return 0
        with mock.patch.object(cli, "cmd_baseline", cmd_baseline), mock.patch.object(cli, "gate", return_value=None):
            cli.main(["baseline", "accept", "--solo", "/a/b", "/c"])
            cli.main(["baseline", "accept", "/a"])
        self.assertEqual((vistos[0].solo, vistos[0].paths), (["/a/b", "/c"], []))
        self.assertEqual((vistos[1].solo, vistos[1].paths), (None, ["/a"]))


if __name__ == "__main__":
    unittest.main()
