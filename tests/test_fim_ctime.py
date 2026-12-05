import os
import time
import unittest

from helpers import Env, core
from sentinel import fim


def _tic():
    time.sleep(0.05)      # el reloj de archivos del núcleo es grueso: sin esto dos cambios seguidos pueden tener el mismo ctime


class HuellaConCtimeTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def tearDown(self):
        self.e.close()

    def kinds(self, res):
        return sorted((r["kind"], os.path.basename(r["path"])) for r in res)

    def test_cambio_con_fecha_devuelta_se_detecta(self):
        """Mismo tamaño y misma fecha de modificación (con `touch`): el ctime delata el cambio de contenido."""
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        st = os.stat(p)
        _tic()
        with open(p, "w") as fh: fh.write("bbbb")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.kinds(self.f.scan()), [("modified", "a.txt")])

    def test_solo_cambia_el_ctime_no_alerta(self):
        """Un cambio de ctime por sí solo (p. ej. un enlace duro nuevo) recalcula pero no avisa."""
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        antes = os.stat(p).st_ctime_ns
        _tic()
        os.link(p, os.path.join(self.e.dir, "enlace"))
        self.assertNotEqual(os.stat(p).st_ctime_ns, antes)
        self.assertEqual(self.f.scan(), [])

    def test_referencia_antigua_sin_ctime_no_alerta(self):
        """Actualizar desde una versión que no guardaba ctime ni huella parcial no produce ningún evento."""
        self.e.write("a.txt", "aaaa")
        self.e.write("b/c.txt", "cccc")
        self.f.init()
        base = self.f.load()
        for v in base["files"].values():
            v.pop("ctime", None); v.pop("parcial", None)
        core.atomic_write_json(self.f.path, base)
        antes = len(self.e.events())
        self.assertEqual(self.f.scan(), [])
        self.assertEqual(self.f.scan(deep=True), [])
        self.assertEqual(len(self.e.events()), antes)

    def test_referencia_antigua_con_cambio_real_si_alerta(self):
        p = self.e.write("a.txt", "aaaa")
        self.f.init()
        st = os.stat(p)
        base = self.f.load()
        for v in base["files"].values():
            v.pop("ctime", None)
        core.atomic_write_json(self.f.path, base)
        with open(p, "w") as fh: fh.write("bbbb")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.kinds(self.f.scan()), [("modified", "a.txt")])

    def test_archivo_grande_huella_parcial(self):
        e = Env(extra="")
        try:
            e.cfg["fim"]["hash_max_mb"] = "0"        # todo cuenta como grande
            f = fim.Fim(e.cfg, e.alerter, e.allow)
            f.hash_max = 1
            p = e.write("grande.bin", "a" * (3 << 20))
            f.init()
            self.assertIn("parcial", f.load()["files"][p])
            st = os.stat(p)
            _tic()
            with open(p, "r+b") as fh:                # mismo tamaño, cambia el principio
                fh.write(b"zzzz")
            os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
            r = f.scan()
            self.assertEqual([(x["kind"], os.path.basename(x["path"])) for x in r], [("modified", "grande.bin")])
        finally:
            e.close()

    def test_vigilancia_rapida_usa_el_ctime(self):
        p = self.e.write("a.txt", "aaaa")
        _, snap = fim.cambios_rapidos([self.e.tree], [], None)
        st = os.stat(p)
        _tic()
        with open(p, "w") as fh: fh.write("bbbb")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        cambios, _ = fim.cambios_rapidos([self.e.tree], [], snap)
        self.assertIn(p, cambios)


if __name__ == "__main__":
    unittest.main()
