"""Vigilancia de tiempo del monitor: un hilo que deja de avanzar dispara el aviso y la salida (con tiempo simulado)."""
import threading
import unittest
from unittest import mock

from helpers import Env
from sentinel import monitor


class VigilanciaTiempoTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)
        self.t = 1000.0
        self.m._reloj = lambda: self.t
        self.m._salir = mock.Mock()
        self.m._espera_aviso = 5

    def test_un_hilo_sano_no_dispara_nada(self):
        self.m._marcar("bucle"); self.m._marcar("consume")
        self.t += 29 * 60
        self.assertEqual(self.m._trabados(), [])

    def test_un_hilo_que_no_marca_avance_dispara_aviso_y_salida(self):
        self.m._marcar("bucle"); self.m._marcar("consume")
        self.t += 20 * 60
        self.m._marcar("bucle")                       # el bucle sigue; la vigilancia en vivo no
        self.t += 11 * 60
        self.assertEqual(self.m._trabados(), ["consume"])
        self.m._abortar(self.m._trabados())
        self.m._salir.assert_called_once_with(70)
        avisos = [x for x in self.e.events() if x["kind"] == "trabado"]
        self.assertEqual(len(avisos), 1)
        self.assertEqual(avisos[0]["sev"], "critical")
        self.assertIn("vigilancia en vivo de archivos", avisos[0]["msg"])

    def test_la_revision_profunda_tiene_mas_margen(self):
        self.m._marcar("bucle", 3)
        self.t += 60 * 60
        self.assertEqual(self.m._trabados(), [])
        self.t += 40 * 60
        self.assertEqual(self.m._trabados(), ["bucle"])

    def test_el_limite_es_configurable_y_cero_lo_desactiva(self):
        self.m._marcar("bucle"); self.t += 3 * 60
        self.e.cfg.set("general", "stall_minutes", "2")
        self.assertEqual(self.m._trabados(), ["bucle"])
        self.e.cfg.set("general", "stall_minutes", "0")
        self.assertEqual(self.m._trabados(), [])

    def test_si_el_alertador_esta_trabado_igual_sale(self):
        bloqueo = threading.Event()
        self.m.alerter = mock.Mock(); self.m.alerter.emit.side_effect = lambda *a, **k: bloqueo.wait(30)
        self.m._espera_aviso = 0.2
        self.m._abortar(["bucle"])
        self.m._salir.assert_called_once_with(70)
        bloqueo.set()

    def test_el_hilo_vigilante_sale_y_avisa_al_detectar_el_atasco(self):
        self.m._marcar("bucle"); self.t += 31 * 60
        self.m._vigilante_tiempo(cada=0.01)           # vuelve tras abortar
        self.m._salir.assert_called_once_with(70)

    def test_un_paso_del_bucle_marca_avance(self):
        self.m._paso("x", lambda: None)
        self.t += 29 * 60
        self.assertEqual(self.m._trabados(), [])


if __name__ == "__main__":
    unittest.main()
