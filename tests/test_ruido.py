import os
import py_compile
import unittest
from unittest import mock

from helpers import Env
from sentinel import fim, pkgcheck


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


if __name__ == "__main__":
    unittest.main()
