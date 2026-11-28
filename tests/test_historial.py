import os
import unittest

from helpers import Env
from sentinel import core, historial


class HistorialTests(unittest.TestCase):
    def test_borra_eventos_e_informes_y_conserva_lo_que_protege(self):
        env = Env()
        self.addCleanup(env.close)
        env.alerter.emit("high", "auth", "fuerza_bruta", "algo", key="k")
        est = core.state_dir()
        quitar = [os.path.join(est, "resolved.json"), os.path.join(est, "incidents.db"), os.path.join(est, "informes", "equipo-1.html"),
                  os.path.join(core.log_dir(), "events.jsonl.1.gz")]
        quedan = [os.path.join(est, n) for n in ("fim_baseline.json", "host_baseline.json", "bans.json")]
        for p in quitar + quedan:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write("x")
        n, errores = historial.borrar()
        self.assertEqual(errores, [])
        self.assertGreaterEqual(n, 5)
        self.assertEqual(env.events(), [])
        self.assertTrue(os.path.exists(os.path.join(core.log_dir(), "events.jsonl")))
        for p in quitar:
            self.assertFalse(os.path.exists(p), p)
        for p in quedan:
            self.assertTrue(os.path.exists(p), p)


if __name__ == "__main__":
    unittest.main()
