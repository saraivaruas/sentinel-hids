import os
import py_compile
import unittest
from unittest import mock

from helpers import Env
from sentinel import fim, hostcheck, pkgcheck


class RutinaTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.close)
        p = mock.patch.object(fim, "SELF_DIRS", (self.env.tree,))
        p.start(); self.addCleanup(p.stop)
        self.fim = fim.Fim(self.env.cfg, self.env.alerter, self.env.allow)
        self.src = self.env.write("pkg/mod.py", "def f():\n    return 1\n")
        self.pyc = os.path.join(self.env.tree, "pkg", "__pycache__", "mod.cpython-%d%d.pyc" % __import__("sys").version_info[:2])
        py_compile.compile(self.src, cfile=self.pyc, doraise=True)
        os.chmod(self.pyc, 0o644)

    def test_cache_que_coincide_con_su_codigo_se_reconoce(self):
        self.assertTrue(fim.cache_verificada(self.pyc, os.getuid()))

    def test_cache_alterada_no_se_acepta(self):
        otro = self.env.write("otro.py", "def f():\n    return 'troyano'\n")
        py_compile.compile(otro, cfile=self.pyc, doraise=True)
        self.assertFalse(fim.cache_verificada(self.pyc, os.getuid()))

    def test_cache_de_otro_dueno_no_se_abre(self):
        self.assertFalse(fim.cache_verificada(self.pyc, os.getuid() + 1))

    def test_cache_recompilada_no_avisa_y_pasa_a_la_referencia(self):
        self.fim.init()
        os.utime(self.src, (1, 1))
        py_compile.compile(self.src, cfile=self.pyc, doraise=True)
        os.chmod(self.pyc, 0o644)
        real = fim.cache_verificada
        with mock.patch.object(fim, "cache_verificada", lambda p: real(p, os.getuid())):
            self.assertEqual([r for r in self.fim.scan() if r["path"] == self.pyc], [])
            self.assertEqual(self.fim.scan(), [])
        self.assertFalse([e for e in self.env.events("low") if e["source"] == "fim"])

    def test_archivo_oficial_se_acepta_una_sola_vez(self):
        self.fim.init()
        with open(self.src, "w") as f:
            f.write("def f():\n    return 2\n")
        with mock.patch.object(pkgcheck, "is_pristine", lambda p, *a: p == self.src):
            self.assertEqual([r for r in self.fim.scan() if r["path"] == self.src], [])
        self.assertEqual([r for r in self.fim.scan() if r["path"] == self.src], [])

    def test_archivo_alterado_sigue_avisando(self):
        self.fim.init()
        with open(self.src, "w") as f:
            f.write("import os\n")
        self.assertTrue([r for r in self.fim.scan() if r["path"] == self.src])

    def test_cambio_de_permisos_de_un_oficial_sigue_avisando(self):
        self.fim.init()
        with open(self.src, "a") as f:
            f.write("# x\n")
        os.chmod(self.src, 0o666)
        with mock.patch.object(pkgcheck, "is_pristine", lambda p, *a: p == self.src):
            self.assertIn("perm", [r["kind"] for r in self.fim.scan() if r["path"] == self.src])


class RepeticionTests(unittest.TestCase):
    def _emitir_dos_veces(self, extra="", **kw):
        env = Env(extra=extra)
        self.addCleanup(env.close)
        t = [1_000_000.0]
        with mock.patch("time.time", lambda: t[0]):
            primero = env.alerter.emit(kw["sev"], kw["source"], kw["kind"], "algo", key="k")
            t[0] += 2 * 3600
            segundo = env.alerter.emit(kw["sev"], kw["source"], kw["kind"], "algo", key="k")
        return primero, segundo

    def test_lo_que_sigue_igual_no_se_repite_a_las_horas(self):
        for source, kind in (("fim", "modified"), ("host", "usb_nuevo"), ("host", "puerto_nuevo")):
            a, b = self._emitir_dos_veces(sev="high", source=source, kind=kind)
            self.assertIsNotNone(a, kind); self.assertIsNone(b, kind)

    def test_lo_critico_y_los_ataques_se_siguen_avisando(self):
        for sev, source, kind in (("critical", "fim", "modified"), ("high", "host", "conexion_sospechosa"), ("high", "auth", "fuerza_bruta")):
            self.assertIsNotNone(self._emitir_dos_veces(sev=sev, source=source, kind=kind)[1], kind)

    def test_con_cero_horas_vuelve_a_lo_de_antes(self):
        self.assertIsNotNone(self._emitir_dos_veces("[ruido]\nrepetir_cada_horas = 0", sev="high", source="fim", kind="modified")[1])


class PuertosEfimerosTests(unittest.TestCase):
    def _n(self, k, proc, scope):
        return hostcheck.norm_listener(k, {"proc": proc, "scope": scope, "port": int(k.split("/")[1])})

    def test_puertos_altos_locales_del_mismo_programa_son_el_mismo(self):
        self.assertEqual(self._n("tcp/40485", "claude", "solo local"), self._n("tcp/33903", "claude", "solo local"))
        self.assertEqual(self._n("udp/46525", "chrome", "172.22.0.1"), self._n("udp/52168", "chrome", "10.0.0.5"))

    def test_lo_alcanzable_desde_fuera_se_sigue_distinguiendo(self):
        self.assertNotEqual(self._n("tcp/40485", "claude", "todas las interfaces"), self._n("tcp/33903", "claude", "todas las interfaces"))
        self.assertNotEqual(self._n("tcp/40485", "claude", "solo local"), self._n("tcp/40485", "otro", "solo local"))
        self.assertNotEqual(self._n("tcp/8000", "php", "solo local"), self._n("tcp/8001", "php", "solo local"))
        self.assertNotEqual(self._n("tcp/40485", "?", "solo local"), self._n("tcp/33903", "?", "solo local"))


if __name__ == "__main__":
    unittest.main()
