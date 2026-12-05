"""Un vigilante que se detiene tiene que avisarlo y volver a arrancar."""
import threading
import unittest
from unittest import mock

from helpers import Env
from sentinel import monitor


class Parada:
    """Como el Event del monitor, pero sin esperar de verdad: se activa tras las vueltas pedidas."""

    def __init__(self, vueltas):
        self.quedan, self.esperas = vueltas, []

    def is_set(self):
        return self.quedan <= 0

    def wait(self, segundos):
        self.esperas.append(segundos); self.quedan -= 1
        return self.is_set()


class VigilantesTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def guardar(self, fn, vueltas):
        m = monitor.Monitor.__new__(monitor.Monitor)
        m.alerter, m.stop = self.e.alerter, Parada(vueltas)
        m._guard("de prueba", fn)
        return m.stop.esperas, [(x["sev"], x["msg"]) for x in self.e.events()]

    def test_si_termina_solo_se_avisa_y_si_insiste_es_grave(self):
        esperas, avisos = self.guardar(lambda: None, 10)
        self.assertEqual([s for s, _ in avisos], ["medium", "high"]); self.assertIn("se detuvo", avisos[0][1])
        g = monitor.GRACIA_PARADA                     # antes de cada aviso, un margen por si es el apagado (ver test_guardia_parada.py)
        self.assertEqual(esperas, [g, 5, g, 5, g, 60, g, 60, g, 60])

    def test_si_falla_se_avisa(self):
        def mal():
            raise OSError("journalctl")
        self.assertIn("falló (OSError)", self.guardar(mal, 2)[1][0][1])

    def test_lo_no_disponible_o_el_reinicio_pedido_no_repiten_avisos(self):
        self.assertEqual(self.guardar(lambda: False, 3), ([60, 60, 60], []))
        self.assertEqual(self.guardar(lambda: "cambio", 2), ([5, 5], []))

    def test_al_apagar_no_se_avisa(self):
        m = monitor.Monitor.__new__(monitor.Monitor)
        m.alerter, m.stop = self.e.alerter, threading.Event()
        m._guard("de prueba", m.stop.set)
        self.assertEqual(self.e.events(), [])


if __name__ == "__main__":
    unittest.main()
