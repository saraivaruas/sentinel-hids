"""El vigilante de módulos no confunde el apagado con una caída: systemd cierra los programas auxiliares a la vez que avisa al monitor."""
import threading
import types
import unittest
from unittest import mock

import helpers  # noqa: F401  (pone el código de Sentinel en la ruta)
from sentinel import monitor


class GuardiaTests(unittest.TestCase):
    def setUp(self):
        self.m = types.SimpleNamespace(stop=threading.Event(), alerter=mock.Mock())

    def guardia(self, fn, segundos=5):
        t = threading.Thread(target=monitor.Monitor._guard, args=(self.m, "de archivos en vivo", fn), daemon=True)
        t.start()
        t.join(segundos)
        self.assertFalse(t.is_alive(), "el vigilante no terminó")

    def test_si_la_orden_de_detenerse_llega_poco_despues_no_avisa(self):
        def modulo():                                   # inotifywait cerrado por systemd; la señal al monitor llega un instante después
            threading.Timer(0.2, self.m.stop.set).start()
            return None
        with mock.patch.object(monitor, "GRACIA_PARADA", 2.0):
            self.guardia(modulo)
        self.m.alerter.emit.assert_not_called()

    def test_tampoco_avisa_si_el_modulo_falla_mientras_se_detiene(self):
        def modulo():
            threading.Timer(0.2, self.m.stop.set).start()
            raise BrokenPipeError("se cerró la tubería")
        with mock.patch.object(monitor, "GRACIA_PARADA", 2.0):
            self.guardia(modulo)
        self.m.alerter.emit.assert_not_called()

    def test_una_caida_de_verdad_avisa_pasado_el_margen(self):
        self.m.alerter.emit.side_effect = lambda *a, **k: self.m.stop.set()       # tras el aviso se detiene, para terminar la prueba
        with mock.patch.object(monitor, "GRACIA_PARADA", 0.05):
            self.guardia(lambda: None)
        self.m.alerter.emit.assert_called_once()
        sev, fuente, tipo, msg = self.m.alerter.emit.call_args[0][:4]
        self.assertEqual((sev, fuente, tipo), ("medium", "monitor", "error"))
        self.assertIn("El módulo de archivos en vivo se detuvo; se reinicia", msg)

    def test_un_modulo_que_no_puede_funcionar_no_espera_ni_avisa(self):
        llamadas = []

        def modulo():
            llamadas.append(1)
            self.m.stop.set()
            return False
        with mock.patch.object(monitor, "GRACIA_PARADA", 30.0):
            self.guardia(modulo, segundos=2)
        self.assertEqual(llamadas, [1])
        self.m.alerter.emit.assert_not_called()

    def test_el_margen_es_corto(self):
        self.assertLessEqual(monitor.GRACIA_PARADA, 5)          # una caída real se sigue avisando en segundos


if __name__ == "__main__":
    unittest.main()
