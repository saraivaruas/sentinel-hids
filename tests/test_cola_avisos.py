import threading
import time
import unittest
from unittest import mock

from helpers import Env
from sentinel import core


class ColaDeAvisos(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.cfg = self.e.cfg
        self.cfg.set("general", "enable_desktop", "yes")

    def tearDown(self):
        self.e.close()

    def test_un_canal_lento_no_frena_a_quien_emite(self):
        al = core.Alerter(self.cfg, quiet=False)
        suelta = threading.Event()
        vistos = []

        def lento(ev):
            suelta.wait(5)
            vistos.append(ev.msg)
        with mock.patch.object(al, "_channels", side_effect=lento):
            t0 = time.monotonic()
            for i in range(5):
                self.assertIsNotNone(al.emit("high", "t", "k", f"m{i}", key=f"k{i}"))
            self.assertLess(time.monotonic() - t0, 1.0)             # emitir no espera al canal
            self.assertEqual(len(self.e.events()), 5)               # el registro ya está escrito
            suelta.set()
            self.assertTrue(al.esperar_cola(5))
        self.assertEqual(vistos, [f"m{i}" for i in range(5)])

    def test_cola_llena_descarta_lo_menos_grave_y_nunca_lo_critico(self):
        self.cfg.set("general", "cola_max", "3")
        al = core.Alerter(self.cfg, quiet=False)
        suelta = threading.Event()
        vistos = []
        with mock.patch.object(al, "_channels", side_effect=lambda ev: (suelta.wait(5), vistos.append(ev.msg))):
            al.emit("high", "t", "k", "ocupa", key="o")                     # lo toma el hilo y se queda esperando
            time.sleep(0.2)
            al.emit("low", "t", "k", "baja", key="b")
            al.emit("critical", "t", "k", "crit1", key="c1")
            al.emit("high", "t", "k", "alta1", key="a1")
            al.emit("high", "t", "k", "alta2", key="a2")                    # cola llena: sale la baja
            al.emit("low", "t", "k", "baja2", key="b2")                     # menos grave que todo: no entra
            al.emit("critical", "t", "k", "crit2", key="c2")                # entra y echa una alta
            suelta.set()
            al.esperar_cola(5)
        self.assertIn("crit1", vistos)
        self.assertIn("crit2", vistos)
        self.assertNotIn("baja", vistos)
        self.assertNotIn("baja2", vistos)
        self.assertEqual(al.descartados, 3)

    def test_solo_criticas_no_se_pierden_aunque_pasen_el_tope(self):
        self.cfg.set("general", "cola_max", "2")
        al = core.Alerter(self.cfg, quiet=False)
        suelta = threading.Event()
        vistos = []
        with mock.patch.object(al, "_channels", side_effect=lambda ev: (suelta.wait(5), vistos.append(ev.msg))):
            for i in range(6):
                al.emit("critical", "t", "k", f"c{i}", key=f"c{i}")
            suelta.set()
            al.esperar_cola(5)
        self.assertEqual(sorted(vistos), [f"c{i}" for i in range(6)])
        self.assertEqual(al.descartados, 0)

    def test_tope_de_avisos_en_pantalla_y_un_solo_resumen(self):
        self.cfg.set("general", "notify_max_per_min", "2")
        al = core.Alerter(self.cfg, quiet=False)
        with mock.patch.object(core, "in_quiet", return_value=False), mock.patch.object(core.Alerter, "desktop") as d, \
                mock.patch.object(core.Alerter, "popup") as p:
            for i in range(6):
                al._channels(core.Event("high", "t", "k", f"m{i}"))
            self.assertEqual(d.call_count, 2)
            al._channels(core.Event("critical", "t", "k", "grave"))          # lo crítico pasa siempre
            self.assertEqual(d.call_count, 3)
            self.assertEqual(al._resumen, 4)
            al._pant.clear()                                                  # pasó el minuto
            al._soltar_resumen()
            self.assertEqual(d.call_count, 4)
            self.assertIn("y 4 avisos más", d.call_args.args[0].msg)
            al._soltar_resumen()
            self.assertEqual(d.call_count, 4)                                 # un solo resumen

    def test_esperar_cola_en_vacio(self):
        al = core.Alerter(self.cfg, quiet=False)
        self.assertTrue(al.esperar_cola(0.1))


if __name__ == "__main__":
    unittest.main()
