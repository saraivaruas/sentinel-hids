"""Un error en un paso del bucle principal no mata al monitor ni detiene los demás pasos."""
import unittest
from unittest import mock

from helpers import Env
from sentinel import monitor


class BucleTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)
        self.m._ult = {"host": 0.0, "fim": 0.0, "fw": 0.0, "deep": 0.0}   # todo vencido: corren todos los pasos
        self.m.heartbeat = mock.Mock(side_effect=OSError("disco lleno"))
        self.m.banner = mock.Mock()
        self.m.host = mock.Mock()
        self.m.fim = mock.Mock()

    def vuelta(self):
        with mock.patch.object(monitor.update, "check", return_value={"available": False}), \
             mock.patch.object(monitor.firewall, "watch"), mock.patch.object(monitor.endurecer, "anotar_estado"), \
             mock.patch("sys.stderr"):
            self.m._vuelta()

    def test_un_latido_que_falla_no_detiene_los_demas_pasos(self):
        self.vuelta()
        self.m.banner.expire.assert_called_once()
        self.m.host.run.assert_any_call(deep=False)
        self.m.fim.scan.assert_any_call()
        self.m.fim.scan.assert_any_call(deep=True)

    def test_si_un_paso_falla_repetido_avisa_una_sola_vez(self):
        for _ in range(5):
            self.vuelta()
        avisos = [x for x in self.e.events() if "latido" in x["msg"]]
        self.assertEqual(len(avisos), 1)
        self.assertEqual(avisos[0]["sev"], "low")

    def test_un_error_al_avisar_tampoco_mata_el_bucle(self):
        self.m.alerter = mock.Mock(); self.m.alerter.emit.side_effect = OSError("disco lleno")
        for _ in range(4):
            self.vuelta()
        self.assertEqual(self.m.banner.expire.call_count, 4)

    def test_al_recuperarse_se_reinicia_la_cuenta(self):
        self.m.heartbeat = mock.Mock(side_effect=[OSError("x"), OSError("x"), None, OSError("x"), OSError("x")])
        for _ in range(5):
            self.vuelta()
        self.assertEqual([x for x in self.e.events() if "latido" in x["msg"]], [])


if __name__ == "__main__":
    unittest.main()
