"""Relevo de vigilantes en Linux: el nuevo arranca con el viejo activo y solo cuando está listo se suelta el viejo (sin hueco sin vigilancia)."""
import os
import shutil
import threading
import time
import unittest
from unittest import mock

from helpers import Env
from sentinel import monitor


class Falso:
    """Un vigilante falso: `listo` y `fin` como los de VigilanteInotify, y anota si lo detuvieron."""

    def __init__(self):
        self.listo, self.fin = threading.Event(), threading.Event()
        self.detenido = False

    def detener(self):
        self.detenido = True
        self.fin.set()


def esperar(cond, seg=5.0):
    limite = time.time() + seg
    while time.time() < limite:
        if cond():
            return True
        time.sleep(0.02)
    return False


class RelevoConFalsosTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)
        self.vigilantes: list[Falso] = []

        def lanza(args, keep):
            v = Falso(); self.vigilantes.append(v)
            return v
        self.m._lanzar_inotify = lanza
        self.hilos: list = []

        class Hilo:
            def __init__(h, target=None, args=(), daemon=None):
                h.a = args
                self.hilos.append(h)

            def start(h):
                pass
        with mock.patch.object(monitor.shutil, "which", return_value="/usr/bin/inotifywait"), mock.patch.object(monitor.threading, "Thread", Hilo):
            self.m.live_fim()
        self.ciclo_dirs = self.hilos[0].a[1]                     # _guard(nombre, ciclo)
        self.resultados: list = []

    def correr(self):
        def hilo():
            self.resultados.append(self.ciclo_dirs())
        t = threading.Thread(target=hilo, daemon=True); t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(self.m.stop.set)                         # se ejecuta antes que el join: el ciclo termina
        return t

    def primer_ciclo_relevado(self):
        t1 = self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 1))
        viejo = self.vigilantes[0]; viejo.listo.set()
        self.assertTrue(esperar(lambda: self.m._gen_viva.get("dirs") == 0))
        self.m._generacion += 1                                  # cambian las raíces
        t1.join(5)
        return viejo

    def test_el_viejo_no_se_detiene_antes_de_que_el_nuevo_este_listo(self):
        viejo = self.primer_ciclo_relevado()
        self.assertEqual(self.resultados, ["cambio"])
        self.assertFalse(viejo.detenido)                         # el ciclo terminó SIN detener su vigilante
        self.assertIn("dirs", self.m._relevo)
        self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 2))
        time.sleep(0.5)
        self.assertFalse(viejo.detenido)                         # el nuevo aún no avisa «listo»: el viejo sigue vigilando
        self.vigilantes[1].listo.set()
        self.assertTrue(esperar(lambda: viejo.detenido))         # ya está listo: se suelta el viejo
        self.assertFalse(self.vigilantes[1].detenido)
        self.assertEqual(self.m._relevo, {})

    def test_si_el_nuevo_no_arranca_el_viejo_sigue(self):
        viejo = self.primer_ciclo_relevado()
        t2 = self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 2))
        self.vigilantes[1].fin.set()                             # el nuevo murió antes de estar listo
        t2.join(5)
        self.assertEqual(self.resultados, ["cambio", None])
        self.assertFalse(viejo.detenido)
        self.assertIn("dirs", self.m._relevo)                    # sigue pendiente: lo soltará el próximo que sí quede listo
        self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 3))
        self.vigilantes[2].listo.set()
        self.assertTrue(esperar(lambda: viejo.detenido))

    def test_sin_aviso_de_listo_se_da_por_listo_tras_el_plazo(self):
        self.m._plazo_listo = 0.3                                # una versión de inotifywait que no escribe «Watches established.»
        viejo = self.primer_ciclo_relevado()
        self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 2))
        self.assertTrue(esperar(lambda: viejo.detenido, 3))      # el nuevo nunca avisó, pero pasó el plazo
        self.assertFalse(self.vigilantes[1].detenido)

    def test_al_parar_el_monitor_se_detienen_los_pendientes(self):
        viejo = self.primer_ciclo_relevado()
        self.assertFalse(viejo.detenido)
        self.m._soltar_relevos()                                 # lo que hace «run» al terminar
        self.assertTrue(viejo.detenido)
        self.assertEqual(self.m._relevo, {})

    def test_al_parar_el_monitor_el_ciclo_activo_y_el_pendiente_se_detienen(self):
        viejo = self.primer_ciclo_relevado()
        self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 2))
        self.m.stop.set()                                        # el nuevo ni siquiera llegó a estar listo
        self.assertTrue(esperar(lambda: self.vigilantes[1].detenido and viejo.detenido))

    def test_las_raices_nuevas_se_vuelven_a_encolar_al_quedar_listo_el_nuevo(self):
        self.m._vigiladas = {"/a"}
        t1 = self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 1))
        self.vigilantes[0].listo.set()
        self.assertTrue(esperar(lambda: self.m._gen_viva.get("dirs") == 0))
        with mock.patch.object(self.m.fim, "roots", return_value=["/a", "/nueva"]):
            self.m._revisar_raices()
        self.assertEqual(self.m.q.get_nowait(), "/nueva")        # al detectarla
        t1.join(5)
        self.correr()
        self.assertTrue(esperar(lambda: len(self.vigilantes) == 2))
        self.assertTrue(self.m.q.empty())                        # aún no está listo
        self.vigilantes[1].listo.set()
        self.assertTrue(esperar(lambda: not self.m.q.empty()))
        self.assertEqual(self.m.q.get_nowait(), "/nueva")        # otra vez al quedar listo: lo que cambió entre medias se ve


@unittest.skipUnless(shutil.which("inotifywait"), "necesita inotifywait")
class RelevoRealTests(unittest.TestCase):
    def test_un_archivo_escrito_durante_el_relevo_llega(self):
        e = Env(); self.addCleanup(e.close)
        a = os.path.join(e.dir, "a"); b = os.path.join(e.dir, "b"); os.makedirs(a); os.makedirs(b)
        m = monitor.Monitor(e.cfg)
        roots = {"r": [a]}
        for p in (mock.patch.object(m.fim, "roots", side_effect=lambda: list(roots["r"])), mock.patch.object(m, "_consume")):
            p.start(); self.addCleanup(p.stop)
        parar = threading.Event()

        def apagar():
            parar.set(); m.stop.set(); m._soltar_relevos()
            for p in list(m.procs):
                p.terminate()
        self.addCleanup(apagar)
        self.assertTrue(m.live_fim())
        vistos: set[str] = set()

        def recolecta():
            while not parar.is_set():
                try:
                    vistos.add(m.q.get(timeout=0.1))
                except Exception:
                    pass
        threading.Thread(target=recolecta, daemon=True).start()
        self.assertTrue(esperar(lambda: m._gen_viva.get("dirs") == 0, 20))      # el primer vigilante ya vigila
        escritos: list[str] = []

        def escribe():
            i = 0
            while not parar.is_set() and (m._gen_viva.get("dirs") != 1 or i < 10):       # hasta que el nuevo esté listo
                i += 1
                ruta = os.path.join(a, f"f{len(escritos)}")
                with open(ruta, "w") as f:
                    f.write("x")
                escritos.append(ruta)
                time.sleep(0.05)
        w = threading.Thread(target=escribe, daemon=True); w.start()
        time.sleep(0.5)
        roots["r"] = [a, b]                                      # cambian las raíces: el ciclo relanza a los ~6 s (1 s de consulta y 5 s de _guard)
        m._revisar_raices()
        self.assertTrue(esperar(lambda: m._gen_viva.get("dirs") == 1, 30))      # el vigilante nuevo ya está listo
        w.join(20)
        time.sleep(1.0)
        self.assertGreater(len(escritos), 40)                    # la escritura cubrió todo el relevo (más de 2 s)
        self.assertEqual([r for r in escritos if r not in vistos], [])           # ni una escritura se perdió durante el relevo
        nuevo = os.path.join(b, "nuevo")
        with open(nuevo, "w") as f:                              # y el vigilante nuevo ve la raíz nueva
            f.write("x")
        self.assertTrue(esperar(lambda: nuevo in vistos))
        apagar()
        self.assertTrue(esperar(lambda: not m.procs, 5))


if __name__ == "__main__":
    unittest.main()
