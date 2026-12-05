import unittest

from helpers import Env


class EstadosFijos(unittest.TestCase):
    def test_usuario_y_puerto_expuesto_no_se_repiten_cada_hora(self):
        e = Env()
        try:
            for kind in ("usuario_nuevo", "puerto_expuesto"):
                self.assertIsNotNone(e.alerter.emit("high", "host", kind, "x", key=f"k:{kind}"))
                e.alerter.dedupe[f"k:{kind}"][0] -= 7200        # pasaron dos horas
                self.assertIsNone(e.alerter.emit("high", "host", kind, "x", key=f"k:{kind}"))
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
