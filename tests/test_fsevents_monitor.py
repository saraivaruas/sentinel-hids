"""El monitor en macOS: usa FSEvents si puede y cae al sondeo si no (con un falso en vez del sistema, para probar en Linux)."""
import ctypes
import os
import threading
import time
import unittest
from unittest import mock

from helpers import Env
from sentinel import fsevents, kqueue_mac, monitor


def esperar(cond, seg=5.0):
    limite = time.time() + seg
    while time.time() < limite:
        if cond():
            return True
        time.sleep(0.02)
    return False


def corre_hasta_que_lo_paren(seguir, limite=20):
    """Lo que hace el stream real: no termina hasta que `seguir()` sea falso."""
    fin = time.time() + limite
    while seguir() and time.time() < fin:
        time.sleep(0.02)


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
    def ciclo(self, vigilar, arranca=True):
        """Una vida del ciclo con un `vigilar` falso (que corre en su propio hilo, como el real). Si `arranca`, avisa «listo» antes de empezar."""
        def envuelto(rutas, entregar, seguir, **kw):
            if arranca:
                kw["listo"]()
            return vigilar(rutas, entregar, seguir, **kw)
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=envuelto):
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
        fin = []

        def vigilar(rutas, entregar, seguir, **kw):
            entregar([(base, fsevents.ROOT_CHANGED)])
            corre_hasta_que_lo_paren(seguir)
            fin.append(seguir())
        self.assertEqual(self.ciclo(vigilar), "cambio")
        self.assertEqual(self.m.q.get_nowait(), self.e.tree)
        time.sleep(0.2)
        self.assertEqual(fin, [])                                         # el stream viejo sigue vigilando hasta que el nuevo esté listo
        self.m._soltar_relevos()                                          # (lo que hace el monitor al detenerse)
        self.assertTrue(esperar(lambda: fin == [False]))

    def test_si_cambian_las_raices_se_relanza_con_las_nuevas(self):
        nueva = os.path.join(self.e.dir, "nueva"); os.makedirs(nueva)
        raices = {"r": [self.e.tree]}
        vistas, primero_siguio = [], []
        self.m._vigiladas = set(raices["r"])

        def vigilar(rutas, entregar, seguir, **kw):
            vistas.append(rutas)
            if len(vistas) == 1:
                self.assertTrue(seguir())
                raices["r"] = [self.e.tree, nueva]                        # aparece una raíz mientras el stream corre
                self.m._revisar_raices()                                  # lo que hace el bucle principal cada 30 s
                self.assertTrue(seguir())                                 # revisar las raíces ya no detiene el stream
                corre_hasta_que_lo_paren(seguir)
                primero_siguio.append(seguir())
        with mock.patch.object(self.m.fim, "roots", side_effect=lambda: list(raices["r"])):
            self.assertEqual(self.ciclo(vigilar), "cambio")
            self.assertEqual(self.ciclo(vigilar), None)                   # la segunda vida ya ve las dos
        self.assertTrue(esperar(lambda: primero_siguio == [False]))       # el segundo stream, ya listo, soltó al primero
        self.assertEqual([sorted(v) for v in vistas], [[os.path.realpath(self.e.tree)], sorted([os.path.realpath(self.e.tree), os.path.realpath(nueva)])])
        self.assertEqual(self.m.q.get_nowait(), nueva)                    # la raíz nueva se manda a revisar

    def test_si_el_stream_no_arranca_cae_al_sondeo_una_sola_vez(self):
        def vigilar(*a, **kw):
            raise OSError("FSEventStreamStart no pudo arrancar el stream")
        with mock.patch.object(self.m, "_sondeo") as sondeo:
            self.assertIs(self.ciclo(vigilar, arranca=False), False)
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
            self.assertIs(self.ciclo(vigilar, arranca=False), False)
            threading.Event().wait(0.2)
        sondeo.assert_called_once()
        self.assertTrue(self.m._arranque_fs.is_set())                     # el aviso de inicio no espera en vano
        a = self.avisos()
        self.assertEqual(len(a), 1)
        self.assertIn("ArgumentError", a[0]["msg"])

    def test_si_se_detiene_el_monitor_el_ciclo_termina_sin_caida(self):
        vistos = []

        def vigilar(rutas, entregar, seguir, **kw):
            self.m.stop.set()
            vistos.append(seguir())
        self.assertIsNone(self.ciclo(vigilar))
        self.assertEqual(vistos, [False])

    def test_sin_nada_que_vigilar_espera_y_pide_reintentar(self):
        with mock.patch.object(self.m.fim, "roots", return_value=[]), mock.patch.object(self.m.stop, "wait") as espera:
            self.assertEqual(self.m._ciclo_fsevents(self.ok), "cambio")
        espera.assert_called_once_with(30)

    # ---------- relevo del stream: el nuevo arranca con el viejo activo y solo cuando está listo se suelta el viejo
    def stream_falso(self):
        """Un `vigilar` falso controlable: cada llamada anota su estado; `listo` se avisa a mano y termina cuando `seguir()` es falso."""
        streams = []

        def vigilar(rutas, entregar, seguir, **kw):
            st = {"listo": kw["listo"], "activo": True, "rutas": rutas}
            streams.append(st)
            corre_hasta_que_lo_paren(seguir)
            st["activo"] = False
        return streams, vigilar

    def lanzar_ciclo(self, vigilar):
        resultados = []

        def hilo():
            try:
                resultados.append(self.m._ciclo_fsevents(self.ok))
            except Exception as e:
                resultados.append(e)
        t = threading.Thread(target=hilo, daemon=True); t.start()
        self.addCleanup(t.join, 5)
        self.addCleanup(self.m.stop.set)                                  # se ejecuta antes que el join
        return t, resultados

    def primer_stream_relevado(self, streams, vigilar):
        t1, r1 = self.lanzar_ciclo(vigilar)
        self.assertTrue(esperar(lambda: len(streams) == 1)); streams[0]["listo"]()
        self.assertTrue(esperar(lambda: self.m._gen_viva.get("fsevents") == 0))
        self.m._generacion += 1                                           # cambian las raíces
        t1.join(5)
        self.assertEqual(r1, ["cambio"])

    def test_el_stream_viejo_no_se_detiene_antes_de_que_el_nuevo_este_listo(self):
        self.m._vigiladas = set(self.m.fim.roots())
        streams, vigilar = self.stream_falso()
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=vigilar):
            self.primer_stream_relevado(streams, vigilar)
            self.assertTrue(streams[0]["activo"])                         # el ciclo terminó SIN detener su stream
            t2, r2 = self.lanzar_ciclo(vigilar)
            self.assertTrue(esperar(lambda: len(streams) == 2))
            time.sleep(0.5)
            self.assertTrue(streams[0]["activo"])                         # el nuevo aún no arrancó: el viejo sigue vigilando
            streams[1]["listo"]()
            self.assertTrue(esperar(lambda: not streams[0]["activo"]))    # ya arrancó: se suelta el viejo
            self.assertTrue(streams[1]["activo"])
            self.m.stop.set(); t2.join(5)
            self.assertTrue(esperar(lambda: not streams[1]["activo"]))

    def test_si_el_stream_nuevo_no_arranca_el_viejo_sigue_y_no_se_cae_al_sondeo(self):
        self.m._vigiladas = set(self.m.fim.roots())
        streams = []

        def vigilar(rutas, entregar, seguir, **kw):
            if streams:
                raise OSError("FSEventStreamStart no pudo arrancar el stream")
            st = {"activo": True, "listo": kw["listo"]}; streams.append(st)
            kw["listo"]()
            corre_hasta_que_lo_paren(seguir)
            st["activo"] = False
        with mock.patch.object(self.m, "_sondeo") as sondeo, mock.patch.object(monitor.fsevents, "vigilar", side_effect=vigilar):
            self.primer_stream_relevado(streams, vigilar)
            t2, r2 = self.lanzar_ciclo(vigilar)
            t2.join(5)
            self.assertEqual(len(r2), 1); self.assertIsInstance(r2[0], OSError)     # el ciclo lanza la excepción: el _guard la avisa y reintenta
            self.assertFalse(self.m._fs_caido)
            sondeo.assert_not_called()
            self.assertTrue(streams[0]["activo"])                         # el viejo sigue vigilando
            self.m._soltar_relevos()
            self.assertTrue(esperar(lambda: not streams[0]["activo"]))

    def test_al_parar_el_monitor_se_detiene_el_stream_pendiente(self):
        self.m._vigiladas = set(self.m.fim.roots())
        streams, vigilar = self.stream_falso()
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=vigilar):
            self.primer_stream_relevado(streams, vigilar)
            self.assertTrue(streams[0]["activo"])
            self.m._soltar_relevos()                                      # lo que hace «run» al terminar
            self.assertTrue(esperar(lambda: not streams[0]["activo"]))

    def test_las_raices_nuevas_se_vuelven_a_encolar_cuando_el_nuevo_stream_esta_listo(self):
        self.m._vigiladas = {self.e.tree}
        streams, vigilar = self.stream_falso()
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=vigilar):
            t1, r1 = self.lanzar_ciclo(vigilar)
            self.assertTrue(esperar(lambda: len(streams) == 1)); streams[0]["listo"]()
            self.assertTrue(esperar(lambda: self.m._gen_viva.get("fsevents") == 0))
            with mock.patch.object(self.m.fim, "roots", return_value=[self.e.tree, "/nueva"]):
                self.m._revisar_raices()
            self.assertEqual(self.m.q.get_nowait(), "/nueva")             # al detectarla
            t1.join(5)
            t2, r2 = self.lanzar_ciclo(vigilar)
            self.assertTrue(esperar(lambda: len(streams) == 2))
            self.assertTrue(self.m.q.empty())
            streams[1]["listo"]()
            self.assertTrue(esperar(lambda: not self.m.q.empty()))
            self.assertEqual(self.m.q.get_nowait(), "/nueva")             # y otra vez al quedar listo
            self.m.stop.set()


class FsEventsYKqueueTests(unittest.TestCase):
    """Las carpetas raíz con FSEvents y los archivos sueltos con kqueue, en la misma vida del ciclo y con el mismo relevo."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.m = monitor.Monitor(self.e.cfg)
        self.addCleanup(self.m.stop.set)
        self.ok = lambda p: not p.endswith(".swp")
        self.suelto = os.path.join(self.e.dir, "zshrc"); open(self.suelto, "w").close()
        self.raices = [self.e.tree, self.suelto]
        self.base = os.path.realpath(self.e.tree)
        p = mock.patch.object(self.m.fim, "roots", side_effect=lambda: list(self.raices)); p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(monitor.kqueue_mac, "disponible", return_value=True); p.start(); self.addCleanup(p.stop)
        self.fs, self.kq = [], []                                     # lo que recibió cada llamada a los vigilantes falsos

    def avisos_kq(self):
        return [x for x in self.e.events() if x["kind"] == "kqueue"]

    def vigilar_fs(self, esperar_parada=False):
        def f(rutas, entregar, seguir, listo=None, **kw):
            st = {"rutas": rutas, "entregar": entregar, "seguir": seguir, "activo": True}
            self.fs.append(st)
            listo()
            if esperar_parada:
                corre_hasta_que_lo_paren(seguir)
            st["activo"] = False
        return f

    def vigilar_kq(self, esperar_parada=False, fallo=None, tras=None):
        def f(archivos, entregar, seguir, listo=None, **kw):
            st = {"archivos": archivos, "entregar": entregar, "seguir": seguir, "activo": True}
            self.kq.append(st)
            if fallo:
                raise fallo
            listo()
            if tras:
                tras(st)
            if esperar_parada:
                corre_hasta_que_lo_paren(seguir)
            st["activo"] = False
        return f

    def ciclo(self, fs=None, kq=None):
        with mock.patch.object(monitor.fsevents, "vigilar", side_effect=fs or self.vigilar_fs()), \
                mock.patch.object(monitor.kqueue_mac, "vigilar_archivos", side_effect=kq or self.vigilar_kq()):
            return self.m._ciclo_fsevents(self.ok)

    def test_las_carpetas_van_a_fsevents_y_los_archivos_sueltos_a_kqueue(self):
        def kq(archivos, entregar, seguir, listo=None, **kw):
            listo()
            entregar([self.suelto, self.suelto + ".swp"])               # kqueue entrega rutas declaradas
        self.assertIsNone(self.ciclo(kq=kq))
        self.assertEqual(self.fs[0]["rutas"], [self.base])               # FSEvents solo la carpeta raíz, no la carpeta padre del archivo
        self.assertEqual(self.m.vigilancia, "FSEvents y kqueue")
        self.assertEqual(self.m.q.get_nowait(), self.suelto)             # el filtro de siempre se aplica a lo de kqueue
        self.assertTrue(self.m.q.empty())

    def test_si_kqueue_no_arranca_se_avisa_una_vez_y_fsevents_sigue(self):
        kq = self.vigilar_kq(fallo=OSError("EMFILE"))
        self.assertIsNone(self.ciclo(kq=kq))
        self.assertEqual(self.m.vigilancia, "FSEvents")
        a = self.avisos_kq()
        self.assertEqual(len(a), 1); self.assertEqual(a[0]["sev"], "low")
        self.assertIn("revisión completa", a[0]["msg"])
        self.assertFalse(self.m._fs_caido)                                # no se cae al sondeo
        self.assertIsNone(self.ciclo(kq=kq))                              # otra vida: el aviso no se repite
        self.assertEqual(len(self.avisos_kq()), 1)

    def test_si_kqueue_no_esta_disponible_se_avisa_y_fsevents_sigue(self):
        with mock.patch.object(monitor.kqueue_mac, "disponible", return_value=False):
            self.assertIsNone(self.ciclo())
        self.assertEqual(self.kq, [])
        self.assertEqual(len(self.avisos_kq()), 1)

    def test_si_kqueue_se_cae_con_la_vida_en_marcha_se_avisa_y_fsevents_sigue(self):
        def cae(st):
            raise RuntimeError("se rompió")
        fs = self.vigilar_fs(esperar_parada=True)
        resultados = []

        def hilo():
            resultados.append(self.ciclo(fs=fs, kq=self.vigilar_kq(tras=cae)))
        t = threading.Thread(target=hilo, daemon=True); t.start()
        self.assertTrue(esperar(lambda: len(self.avisos_kq()) == 1))
        self.assertTrue(self.fs[0]["activo"])                             # FSEvents sigue vigilando
        self.m.stop.set(); t.join(5)
        self.assertEqual(resultados, [None])

    def test_si_fsevents_no_arranca_cae_al_sondeo_y_kqueue_se_detiene(self):
        def fs(*a, **kw):
            raise OSError("FSEventStreamStart no pudo arrancar el stream")
        with mock.patch.object(self.m, "_sondeo") as sondeo:
            self.assertIs(self.ciclo(fs=fs, kq=self.vigilar_kq(esperar_parada=True)), False)
            threading.Event().wait(0.2)
        sondeo.assert_called_once()
        self.assertTrue(esperar(lambda: not self.kq[0]["activo"]))        # el sondeo ya cubre los archivos: kqueue no sigue
        self.assertEqual(self.avisos_kq(), [])

    def test_solo_archivos_sueltos_usan_solo_kqueue(self):
        self.raices = [self.suelto]
        self.assertIsNone(self.ciclo())
        self.assertEqual(self.fs, [])
        self.assertEqual(self.kq[0]["archivos"], [self.suelto])
        self.assertEqual(self.m.vigilancia, "kqueue")

    def test_solo_archivos_sueltos_y_kqueue_roto_espera_y_reintenta(self):
        self.raices = [self.suelto]
        with mock.patch.object(self.m.stop, "wait") as espera:
            self.assertEqual(self.ciclo(kq=self.vigilar_kq(fallo=OSError("x"))), "cambio")
        espera.assert_any_call(30)
        self.assertEqual(len(self.avisos_kq()), 1)
        self.assertTrue(self.m._arranque_fs.is_set())

    def test_el_relevo_detiene_los_dos_vigilantes_de_la_vida_vieja_solo_al_estar_lista_la_nueva(self):
        resultados = []

        def hilo():
            try:
                resultados.append(self.ciclo(fs=self.vigilar_fs(True), kq=self.vigilar_kq(True)))
            except Exception as e:
                resultados.append(e)
        t = threading.Thread(target=hilo, daemon=True); t.start()
        self.addCleanup(self.m.stop.set)
        self.assertTrue(esperar(lambda: self.m._gen_viva.get("fsevents") == 0))
        self.m._generacion += 1
        t.join(5)
        self.assertEqual(resultados, ["cambio"])
        self.assertTrue(self.fs[0]["activo"] and self.kq[0]["activo"])    # los dos siguen mientras el relevo está pendiente
        self.m._soltar_relevos()
        self.assertTrue(esperar(lambda: not self.fs[0]["activo"] and not self.kq[0]["activo"]))


if __name__ == "__main__":
    unittest.main()
