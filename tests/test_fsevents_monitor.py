"""El monitor en macOS: usa FSEvents si puede y cae al sondeo si no (con un falso en vez del sistema, para probar en Linux)."""
import ctypes
import os
import threading
import unittest
from unittest import mock

from helpers import Env
from sentinel import fsevents, monitor


class FsEventsMonitorTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)
        self.ok = lambda p: not p.endswith(".swp")

    def avisos(self):
        return [x for x in self.e.events() if x["kind"] == "fsevents"]

    def live(self, disponible=True, **conf):
        for k, v in conf.items():
            self.e.cfg.set("fim", k, v)
        with mock.patch("shutil.which", return_value=None), mock.patch.object(monitor.plataforma, "ES_MAC", True), \
                mock.patch.object(monitor.fsevents, "disponible", return_value=disponible), \
                mock.patch.object(self.m, "_sondeo") as sondeo, mock.patch.object(self.m, "_consume"), mock.patch.object(self.m, "_guard") as guard:
            self.m._arranque_fs.set()                       # el hilo falso no arranca nada: no hay que esperarlo
            r = self.m.live_fim()
            threading.Event().wait(0.2)
        return r, sondeo, guard

    # ---------- elección al arrancar
    def test_con_fsevents_disponible_se_usa_y_no_se_hace_sondeo(self):
        r, sondeo, guard = self.live()
        self.assertTrue(r)
        sondeo.assert_not_called()
        self.assertEqual(guard.call_args[0][0], "de archivos en vivo (FSEvents)")
        self.assertEqual(self.m.vigilancia, "FSEvents")
        self.assertEqual(self.m._vigiladas, set(self.m.fim.roots()))      # para que _revisar_raices relance el stream
        self.assertEqual(self.avisos(), [])

    def test_la_opcion_apagada_usa_el_sondeo_sin_avisar(self):
        r, sondeo, guard = self.live(fsevents="no", poll_seconds="7")
        self.assertTrue(r)
        sondeo.assert_called_once(); guard.assert_not_called()
        self.assertEqual(self.m.vigilancia, "sondeo cada 7 s")
        self.assertEqual(self.avisos(), [])

    def test_sin_fsevents_cae_al_sondeo_y_avisa_una_vez(self):
        r, sondeo, guard = self.live(disponible=False)
        self.assertTrue(r)
        sondeo.assert_called_once(); guard.assert_not_called()
        self.assertEqual(self.m.vigilancia, "sondeo cada 10 s")
        with mock.patch.object(self.m, "_sondeo") as otro:
            self.m._caer_al_sondeo(self.ok, "otra vez")                   # no arranca un segundo sondeo
            threading.Event().wait(0.1)
        otro.assert_not_called()
        a = self.avisos()
        self.assertEqual(len(a), 1); self.assertEqual(a[0]["sev"], "low")

    def test_en_linux_sin_inotify_sigue_sin_vigilar_en_vivo(self):
        with mock.patch("shutil.which", return_value=None), mock.patch.object(monitor.plataforma, "ES_MAC", False):
            self.assertFalse(self.m.live_fim())

    # ---------- el ciclo del stream
    def ciclo(self, vigilar):
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=vigilar):
            return self.m._ciclo_fsevents(self.ok)

    def test_los_eventos_se_traducen_filtran_y_encolan(self):
        base = os.path.realpath(self.e.tree)
        cola = []

        def vigilar(rutas, entregar, seguir, **kw):
            self.assertEqual(rutas, [base])
            entregar([(base + "/a.conf", 0x100), (base + "/b.swp", 0x100), ("/otro/sitio", 0x100)])
            self.assertTrue(seguir())
        self.assertIsNone(self.ciclo(vigilar))
        while not self.m.q.empty():
            cola.append(self.m.q.get_nowait())
        self.assertEqual(cola, [self.e.tree + "/a.conf"])

    def test_eventos_perdidos_encolan_la_raiz_entera(self):
        base = os.path.realpath(self.e.tree)

        def vigilar(rutas, entregar, seguir, **kw):
            entregar([(base, fsevents.MUST_SCAN_SUBDIRS)])
            entregar([("", fsevents.KERNEL_DROPPED)])
        self.ciclo(vigilar)
        self.assertEqual([self.m.q.get_nowait(), self.m.q.get_nowait()], [self.e.tree, self.e.tree])

    def test_raiz_cambiada_encola_la_raiz_y_relanza(self):
        base = os.path.realpath(self.e.tree)

        def vigilar(rutas, entregar, seguir, **kw):
            entregar([(base, fsevents.ROOT_CHANGED)])
            self.assertFalse(seguir())                                    # el stream se cierra para relanzarse
        self.assertEqual(self.ciclo(vigilar), "cambio")
        self.assertEqual(self.m.q.get_nowait(), self.e.tree)

    def test_si_cambian_las_raices_se_relanza_con_las_nuevas(self):
        nueva = os.path.join(self.e.dir, "nueva"); os.makedirs(nueva)
        raices = {"r": [self.e.tree]}
        vistas = []
        self.m._vigiladas = set(raices["r"])

        def vigilar(rutas, entregar, seguir, **kw):
            vistas.append(rutas)
            if len(vistas) == 1:
                self.assertTrue(seguir())
                raices["r"] = [self.e.tree, nueva]                        # aparece una raíz mientras el stream corre
                self.m._revisar_raices()                                  # lo que hace el bucle principal cada 30 s
                self.assertFalse(seguir())
        with mock.patch.object(self.m.fim, "roots", side_effect=lambda: list(raices["r"])):
            self.assertEqual(self.ciclo(vigilar), "cambio")
            self.assertEqual(self.ciclo(vigilar), None)                   # la segunda vida ya ve las dos
        self.assertEqual([sorted(v) for v in vistas], [[os.path.realpath(self.e.tree)], sorted([os.path.realpath(self.e.tree), os.path.realpath(nueva)])])
        self.assertEqual(self.m.q.get_nowait(), nueva)                    # la raíz nueva se manda a revisar

    def test_si_el_stream_no_arranca_cae_al_sondeo_una_sola_vez(self):
        def vigilar(*a, **kw):
            raise OSError("FSEventStreamStart no pudo arrancar el stream")
        with mock.patch.object(self.m, "_sondeo") as sondeo:
            self.assertIs(self.ciclo(vigilar), False)
            self.assertIs(self.m._ciclo_fsevents(self.ok), False)         # los reintentos del _guard no vuelven a intentarlo
            threading.Event().wait(0.2)
        sondeo.assert_called_once()
        self.assertTrue(self.m._arranque_fs.is_set())
        self.assertEqual(len(self.avisos()), 1)
        self.assertIn("sondeo", self.m.vigilancia)

    def test_un_error_de_ctypes_al_arrancar_tambien_cae_al_sondeo(self):
        def vigilar(*a, **kw):
            raise ctypes.ArgumentError("argument 2: wrong type")       # una firma mal declarada no debe dejar reintentando para siempre
        with mock.patch.object(self.m, "_sondeo") as sondeo:
            self.assertIs(self.ciclo(vigilar), False)
            threading.Event().wait(0.2)
        sondeo.assert_called_once()
        self.assertTrue(self.m._arranque_fs.is_set())                     # el aviso de inicio no espera en vano
        a = self.avisos()
        self.assertEqual(len(a), 1)
        self.assertIn("ArgumentError", a[0]["msg"])

    def test_si_se_detiene_el_monitor_el_ciclo_termina_sin_caida(self):
        def vigilar(rutas, entregar, seguir, **kw):
            self.m.stop.set()
            self.assertFalse(seguir())
        self.assertIsNone(self.ciclo(vigilar))

    def test_sin_nada_que_vigilar_espera_y_pide_reintentar(self):
        with mock.patch.object(self.m.fim, "roots", return_value=[]), mock.patch.object(self.m.stop, "wait") as espera:
            self.assertEqual(self.m._ciclo_fsevents(self.ok), "cambio")
        espera.assert_called_once_with(30)


if __name__ == "__main__":
    unittest.main()
