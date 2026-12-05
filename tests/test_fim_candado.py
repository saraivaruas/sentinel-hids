import os
import threading
import time
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import fim


class ReferenciaSinCarrerasTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def test_un_accept_durante_la_revision_no_se_pierde(self):
        a = self.e.write("a.txt", "uno"); b = self.e.write("b.txt", "dos")
        self.f.init()
        new = fim.snapshot([self.e.tree], [], 1 << 20, rehash=True)      # lo que la revisión vio al empezar
        open(b, "w").write("dos cambiado")
        self.f.accept([b])                                                # alguien acepta b mientras la revisión sigue
        self.f._absorber(new, [a])                                        # la revisión absorbe lo suyo con su foto vieja
        files = self.f.load()["files"]
        self.assertEqual(files[b]["size"], len("dos cambiado"))            # lo aceptado se conserva
        self.assertEqual(self.f.scan(), [])

    def test_refrescar_y_absorber_no_pisan_lo_ajeno(self):
        a = self.e.write("a.txt", "uno")
        self.f.init()
        viejo = self.f.load()["files"][a]
        base = self.f.load(); base["files"][a] = dict(viejo, size=999)
        core.atomic_write_json(self.f.path, base)                         # otro proceso cambió la entrada
        self.f._refrescar({a: viejo}, {a: dict(viejo, ctime=1)})
        self.assertEqual(self.f.load()["files"][a]["size"], 999)

    def test_escribir_espera_el_candado_y_si_no_llega_no_rompe(self):
        a = self.e.write("a.txt", "uno")
        self.f.init()
        new = fim.snapshot([self.e.tree], [], 1 << 20, rehash=True)
        open(a, "w").write("otro contenido")
        suelto = threading.Event()

        def retiene():
            with self.f._candado():
                suelto.wait(5)
        t = threading.Thread(target=retiene); t.start()
        time.sleep(0.2)
        with mock.patch.object(fim, "ESPERA_CANDADO", 0.2):
            self.f._absorber(dict(new, **fim.snapshot([a], [], 1 << 20, rehash=True)), [a])      # no consigue el candado: se rinde sin romper
        self.assertNotEqual(self.f.load()["files"][a]["size"], len("otro contenido"))
        res = []
        h = threading.Thread(target=lambda: res.append(self.f.accept([a])))
        h.start(); time.sleep(0.2)
        self.assertEqual(res, [])                                         # accept espera mientras alguien tiene el candado
        suelto.set(); t.join(); h.join(5)
        self.assertEqual(len(res), 1)
        self.assertEqual(self.f.load()["files"][a]["size"], len("otro contenido"))

    def test_escrituras_a_la_vez_no_corrompen(self):
        archivos = [self.e.write(f"f{i}.txt", "x") for i in range(8)]
        self.f.init()
        for p in archivos:
            open(p, "w").write("cambiado " + p)
        hilos = [threading.Thread(target=self.f.accept, args=([p],)) for p in archivos]
        [h.start() for h in hilos]; [h.join(30) for h in hilos]
        self.assertEqual(self.f.scan(), [])                               # las ocho aceptaciones quedaron


if __name__ == "__main__":
    unittest.main()
