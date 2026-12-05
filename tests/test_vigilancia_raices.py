import threading
import unittest
from unittest import mock

from helpers import Env
from sentinel import monitor


class RaicesQueAparecenTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)

    def test_una_raiz_nueva_relanza_los_vigilantes_y_se_manda_a_revisar(self):
        self.m._vigiladas = {"/a"}
        proc = mock.Mock(); self.m.procs.append(proc)
        with mock.patch.object(self.m.fim, "roots", return_value=["/a"]):
            self.m._revisar_raices()
        self.assertEqual(self.m._generacion, 0); proc.terminate.assert_not_called()          # sin cambios no se toca nada
        with mock.patch.object(self.m.fim, "roots", return_value=["/a", "/etc/sudoers.d"]):
            self.m._revisar_raices()
        self.assertEqual(self.m._generacion, 1)
        proc.terminate.assert_not_called()                  # el vigilante viejo sigue: lo suelta el relevo cuando el nuevo esté listo
        self.assertEqual(self.m.q.get_nowait(), "/etc/sudoers.d")
        self.assertEqual(self.m._vigiladas, {"/a", "/etc/sudoers.d"})

    def test_una_raiz_borrada_tambien_relanza_pero_no_revisa_nada(self):
        self.m._vigiladas = {"/a", "/b"}
        with mock.patch.object(self.m.fim, "roots", return_value=["/a"]):
            self.m._revisar_raices()
        self.assertEqual(self.m._generacion, 1)
        self.assertTrue(self.m.q.empty())

    def test_sin_inotify_no_hace_nada(self):
        self.m._vigiladas = None
        with mock.patch.object(self.m.fim, "roots", side_effect=AssertionError("no debía mirar")):
            self.m._revisar_raices()

    def test_el_vigilante_arranca_de_nuevo_con_las_raices_de_hoy(self):
        estado = {"roots": ["/uno"]}
        lanzados, args_vistos = [], []

        class Hilo:
            def __init__(self, target=None, args=(), daemon=None):
                lanzados.append((target, args))

            def start(self):
                pass
        def vigila(args, keep):
            args_vistos.append(args)
            if len(args_vistos) == 1:
                estado["roots"] = ["/uno", "/dos"]                           # aparece una raíz mientras el vigilante corre
        class V:
            def __init__(self):
                self.listo, self.fin = threading.Event(), threading.Event()
                self.listo.set()

            def detener(self):
                pass

        def lanza(args, keep):
            vigila(args, keep)
            v = V(); v.fin.set()
            return v
        self.m._lanzar_inotify = lanza
        with mock.patch.object(monitor.shutil, "which", return_value="/usr/bin/inotifywait"), mock.patch.object(monitor.threading, "Thread", Hilo), \
             mock.patch.object(self.m.fim, "roots", side_effect=lambda: list(estado["roots"])), mock.patch.object(monitor.os.path, "isdir", return_value=True), \
             mock.patch.object(monitor.os.path, "islink", return_value=False):
            self.m.live_fim()
            ciclo_dirs = lanzados[0][1][1]                                  # el hilo de carpetas: _guard(nombre, ciclo)
            self.assertEqual(ciclo_dirs(), "cambio")
            self.assertEqual(ciclo_dirs(), None)                             # la segunda vida ya ve las dos y no hay más cambios
        self.assertEqual(args_vistos, [["-r", "/uno"], ["-r", "/uno", "/dos"]])


if __name__ == "__main__":
    unittest.main()
