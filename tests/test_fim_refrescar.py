import os
import time
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import fim


class RefrescarReferenciaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def _a_formato_viejo(self):
        base = self.f.load()
        for v in base["files"].values():
            v.pop("ctime", None); v.pop("parcial", None)
        core.atomic_write_json(self.f.path, base)

    def _lecturas(self, fn):
        real = core.abrir_regular
        with mock.patch.object(fim.core, "abrir_regular", side_effect=real) as m:
            r = fn()
        return r, m.call_count

    def test_referencia_vieja_se_completa_y_la_segunda_pasada_no_hashea(self):
        for i in range(5):
            self.e.write(f"a{i}.txt", f"contenido {i}")
        self.f.init()
        self._a_formato_viejo()
        r, n1 = self._lecturas(self.f.scan)
        self.assertEqual(r, [])
        self.assertGreaterEqual(n1, 5)
        self.assertTrue(all("ctime" in v for v in self.f.load()["files"].values()))
        r, n2 = self._lecturas(self.f.scan)
        self.assertEqual(r, [])
        self.assertEqual(n2, 0)

    def test_cambio_real_con_fecha_devuelta_avisa_y_no_se_refresca(self):
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        antes = self.f.load()["files"][p]
        st = os.stat(p)
        time.sleep(0.05)
        with open(p, "w") as fh:
            fh.write("bbbb")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        for _ in range(2):
            self.assertEqual([x["kind"] for x in self.f.scan()], ["modified"])
            self.assertEqual(self.f.load()["files"][p], antes)

    def test_sin_nada_que_refrescar_no_reescribe_la_referencia(self):
        self.e.write("a.txt", "aaaa")
        self.f.init()
        with mock.patch.object(core, "atomic_write_json", wraps=core.atomic_write_json) as m:
            self.f.scan(); self.f.scan(deep=True)
        self.assertEqual([c for c in m.call_args_list if c.args[0] == self.f.path], [])

    def test_ctime_cambiado_sin_cambio_real_se_refresca_una_vez(self):
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        time.sleep(0.05)
        os.link(p, os.path.join(self.e.dir, "enlace"))
        _, n1 = self._lecturas(self.f.scan)
        self.assertEqual(n1, 1)
        _, n2 = self._lecturas(self.f.scan)
        self.assertEqual(n2, 0)

    def test_no_pisa_un_cambio_hecho_en_la_referencia_durante_la_pasada(self):
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        al_dia = {p: self.f.load()["files"][p]}
        otra = dict(al_dia[p], uid=4242)                 # otro proceso acepta algo mientras corre la revisión
        base = self.f.load(); base["files"][p] = otra
        core.atomic_write_json(self.f.path, base)
        self.f._refrescar(al_dia, {p: dict(otra, ctime=1)})
        self.assertEqual(self.f.load()["files"][p], otra)

    def test_medida_arbol_grande(self):
        n = int(os.environ.get("SENTINEL_PRUEBA_ARCHIVOS", "2000"))
        for i in range(n):
            self.e.write(f"d{i % 50}/f{i}.txt", f"x{i}")
        self.f.init()
        self._a_formato_viejo()
        t0 = time.time(); self.f.scan(); t1 = time.time(); self.f.scan(); t2 = time.time()
        print(f"\n[medida] {n} archivos: primera pasada {t1 - t0:.2f} s, segunda {t2 - t1:.2f} s")


if __name__ == "__main__":
    unittest.main()
