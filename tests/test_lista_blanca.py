"""«Esto es normal» no puede colar más de lo que se ve: el nombre de un proceso lo elige quien lo ejecuta."""
import io
import unittest
from contextlib import redirect_stderr, redirect_stdout

from helpers import Env, core
from sentinel import cli, normal


class ListaBlancaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(extra="[allow]\nips =\nprocs =\nports =\npaths =\n"); self.addCleanup(self.e.close)

    def evento(self, proc):
        return {"source": "host", "kind": "lector_de_teclado", "sev": "medium", "data": {"proc": proc}}

    def test_un_nombre_con_comas_o_saltos_no_se_ofrece(self):
        self.assertEqual(normal.args_for(self.evento("evsieve")), ["allow", "proc", "evsieve"])
        self.assertEqual(normal.args_for(self.evento("Web Content")), ["allow", "proc", "Web Content"])
        for malo in ("a,sshd", "x\nips = 0.0.0.0/0", "x\r", " ", ""):
            self.assertIsNone(normal.args_for(self.evento(malo)), repr(malo))

    def test_el_comando_tampoco_los_acepta(self):
        with open(core.conf_path(), encoding="utf-8") as f:
            antes = f.read()
        for tipo, valor in (("proc", "a,sshd"), ("proc", "x\n[ban]"), ("port", "22,23"), ("port", "99999"), ("ip", "todo"), ("path", "/a\n/b")):
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["allow", tipo, valor]), 1, (tipo, valor))
        with open(core.conf_path(), encoding="utf-8") as f:
            self.assertEqual(f.read(), antes)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["allow", "ip", "203.0.113.0/24"]), 0)
        self.assertIn("203.0.113.0/24", core.load_config().get("allow", "ips"))


if __name__ == "__main__":
    unittest.main()
