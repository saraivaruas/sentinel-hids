"""Lugares de persistencia de Linux: rutas, gravedad, instalaciones existentes, excludes solo en la web y macOS."""
import os
import unittest

from helpers import Env
from sentinel import fim


class ExcludesWebTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.addCleanup(self.e.close)
        self.web = os.path.join(self.e.dir, "www")
        os.makedirs(self.web)
        self.e.cfg.set("fim", "www", self.web)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def test_log_en_ruta_critica_se_vigila_y_en_la_web_no(self):
        self.e.write("cron.d/tarea.log", "* * * * * root x")
        open(os.path.join(self.web, "app.log"), "w").write("x")
        snap = fim.snapshot([self.e.tree, self.web], self.f.excludes, 0, codigo=self.f.codigo)
        self.assertIn(os.path.join(self.e.tree, "cron.d", "tarea.log"), snap)
        self.assertNotIn(os.path.join(self.web, "app.log"), snap)

    def test_carpeta_excluida_fuera_de_la_web_se_recorre(self):
        self.e.write("cache/x.so", "m")
        snap = fim.snapshot([self.e.tree], ["*/cache/*"], 0, codigo=self.f.codigo)
        self.assertIn(os.path.join(self.e.tree, "cache", "x.so"), snap)

    def test_ds_store_se_sigue_ignorando_en_todas_partes(self):
        self.e.write("x/.DS_Store", "m")
        snap = fim.snapshot([self.e.tree], ["*/.DS_Store"], 0, codigo=self.f.codigo)
        self.assertNotIn(os.path.join(self.e.tree, "x", ".DS_Store"), snap)


if __name__ == "__main__":
    unittest.main()
