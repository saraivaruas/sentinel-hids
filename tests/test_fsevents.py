"""FSEvents (macOS): en Linux se prueba con una capa de bibliotecas falsa que invoca el callback con arreglos ctypes reales
(char**, UInt32[], UInt64[]); la prueba con el sistema de verdad solo corre en macOS."""
import ctypes
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import Env  # noqa: F401  (también deja sentinel en sys.path)
from sentinel import fsevents as fe


class BibliotecaFalsa:
    """Imita las funciones de CoreServices/CoreFoundation/libSystem que usa `vigilar`, anotando cada llamada."""

    def __init__(self, crea=True, arranca=True):
        self.llamadas, self.cb, self.args_create, self.valores = [], None, None, None
        self.crea, self.arranca = crea, arranca
        self.kCFTypeArrayCallBacks = 0x1000
        self._n = 0x100
        self.vivos = []

    def _nuevo(self):
        self._n += 8
        return self._n

    def CFStringCreateWithCString(self, alloc, cadena, codificacion):
        self.llamadas.append(("string", cadena, codificacion))
        return self._nuevo()

    def CFArrayCreate(self, alloc, valores, n, callbacks):
        self.valores = [valores[i] for i in range(n)]
        self.llamadas.append(("array", n, callbacks))
        return self._nuevo()

    def FSEventStreamCreate(self, alloc, cb, info, arreglo, desde, latencia, flags):
        self.cb, self.args_create = cb, (alloc, info, desde, latencia, flags)
        self.llamadas.append(("create",))
        return self._nuevo() if self.crea else None

    def dispatch_queue_create(self, etiqueta, attr):
        self.llamadas.append(("cola", etiqueta, attr))
        self.cola = self._nuevo()
        return self.cola

    def FSEventStreamSetDispatchQueue(self, flujo, cola):
        self.llamadas.append(("setcola",))

    def FSEventStreamStart(self, flujo):
        self.llamadas.append(("start",))
        return 1 if self.arranca else 0

    def FSEventStreamStop(self, flujo):
        self.llamadas.append(("stop",))

    def FSEventStreamInvalidate(self, flujo):
        self.llamadas.append(("invalidate",))

    def FSEventStreamRelease(self, flujo):
        self.llamadas.append(("release",))

    def dispatch_release(self, cola):
        self.llamadas.append(("dispatch_release",))

    def dispatch_sync_f(self, cola, contexto, tarea):
        self.llamadas.append(("sync", cola))
        tarea(contexto)

    def CFRelease(self, x):
        self.llamadas.append(("cfrelease", x))

    def nombres(self):
        return [x[0] for x in self.llamadas]

    def emitir(self, eventos):
        """Como el sistema: char**, flags UInt32[] e ids UInt64[] reales."""
        n = len(eventos)
        rutas = (ctypes.c_char_p * n)(*[r if isinstance(r, bytes) else r.encode() for r, _ in eventos])
        flags = (ctypes.c_uint32 * n)(*[f for _, f in eventos])
        ids = (ctypes.c_uint64 * n)(*range(1, n + 1))
        self.vivos.append((rutas, flags, ids))
        self.cb(self._n, None, n, rutas, flags, ids)


def vigilar_en_hilo(lib, entregar, rutas=("/a",), **kw):
    """Corre `vigilar` en un hilo hasta que el test termine con `fin.set()`; devuelve (hilo, fin, resultado)."""
    fin, listo, res = threading.Event(), threading.Event(), {}

    def correr():
        try:
            fe.vigilar(list(rutas), entregar, lambda: not fin.is_set(), lib=lib, listo=listo.set, espera=0.01, gracia=0, **kw)
        except BaseException as e:
            res["error"] = e
            listo.set()
    t = threading.Thread(target=correr, daemon=True)
    t.start()
    listo.wait(5)
    return t, fin, res


class VigilarConBibliotecaFalsaTests(unittest.TestCase):
    def test_crea_el_stream_con_los_parametros_pedidos_y_lo_cierra_en_orden(self):
        lib, vistos = BibliotecaFalsa(), []
        t, fin, res = vigilar_en_hilo(lib, vistos.append, rutas=["/a", "/b"])
        alloc, info, desde, latencia, flags = lib.args_create
        self.assertEqual((alloc, info), (None, None))
        self.assertEqual(desde, 0xFFFFFFFFFFFFFFFF)                              # kFSEventStreamEventIdSinceNow
        self.assertEqual(latencia, 0.5)
        self.assertEqual(flags, 0x10 | 0x02 | 0x04)                              # FileEvents | NoDefer | WatchRoot, sin UseCFTypes
        self.assertEqual([x[1] for x in lib.llamadas if x[0] == "string"], [b"/a", b"/b"])
        self.assertEqual(lib.valores, [0x108, 0x110])                            # el arreglo lleva los CFString creados
        fin.set(); t.join(5)
        self.assertNotIn("error", res)
        n = lib.nombres()
        self.assertEqual(n[n.index("start"):n.index("start") + 4], ["start", "stop", "invalidate", "sync"])   # vacía la cola antes de soltar nada
        self.assertEqual(next(x for x in lib.llamadas if x[0] == "sync")[1], lib.cola)   # en la misma cola del stream
        self.assertIsNone(next(x for x in lib.llamadas if x[0] == "cola")[2])           # cola serie
        self.assertLess(n.index("invalidate"), n.index("release"))
        self.assertLess(n.index("release"), n.index("dispatch_release"))
        self.assertEqual(n.count("cfrelease"), 3)                                 # las 2 cadenas y el arreglo

    def test_el_callback_decodifica_rutas_y_flags(self):
        lib, vistos = BibliotecaFalsa(), []
        t, fin, _ = vigilar_en_hilo(lib, vistos.append)
        lib.emitir([("/private/etc/hosts", 0x1000), ("/private/etc/ssh", 0x20100 | 0x400)])
        fin.set(); t.join(5)
        self.assertEqual(vistos, [[("/private/etc/hosts", 0x1000), ("/private/etc/ssh", 0x20500)]])

    def test_rutas_con_bytes_raros_no_rompen_el_callback(self):
        lib, vistos = BibliotecaFalsa(), []
        t, fin, _ = vigilar_en_hilo(lib, vistos.append)
        lib.emitir([(b"/a/\xff\xfe", 0x100)])
        fin.set(); t.join(5)
        self.assertEqual(vistos[0][0][0], os.fsdecode(b"/a/\xff\xfe"))

    def test_si_entregar_falla_el_callback_no_deja_escapar_la_excepcion(self):
        lib = BibliotecaFalsa()

        def mal(eventos):
            raise RuntimeError("fallo del que recibe")
        t, fin, res = vigilar_en_hilo(lib, mal)
        lib.emitir([("/a/x", 0x100)])                                              # si escapara, este emitir lanzaría
        fin.set(); t.join(5)
        self.assertNotIn("error", res)

    def test_un_callback_sin_eventos_no_entrega_nada(self):
        lib, vistos = BibliotecaFalsa(), []
        t, fin, _ = vigilar_en_hilo(lib, vistos.append)
        lib.emitir([])
        fin.set(); t.join(5)
        self.assertEqual(vistos, [])

    def test_si_no_se_puede_crear_el_stream_lanza_oserror_y_libera_lo_creado(self):
        lib = BibliotecaFalsa(crea=False)
        with self.assertRaises(OSError):
            fe.vigilar(["/a"], lambda e: None, lambda: True, lib=lib, gracia=0)
        n = lib.nombres()
        self.assertNotIn("start", n)
        self.assertEqual(n.count("cfrelease"), 2)                                  # la cadena y el arreglo no quedan colgados

    def test_si_no_arranca_lanza_oserror_e_invalida_antes_de_liberar(self):
        lib = BibliotecaFalsa(arranca=False)
        with self.assertRaises(OSError):
            fe.vigilar(["/a"], lambda e: None, lambda: True, lib=lib, gracia=0)
        n = lib.nombres()
        self.assertLess(n.index("invalidate"), n.index("release"))
        self.assertIn("dispatch_release", n)

    def test_sin_rutas_lanza_oserror(self):
        with self.assertRaises(OSError):
            fe.vigilar([], lambda e: None, lambda: True, lib=BibliotecaFalsa(), gracia=0)

    def test_si_seguir_ya_es_falso_arranca_y_se_cierra_limpio(self):
        lib = BibliotecaFalsa()
        fe.vigilar(["/a"], lambda e: None, lambda: False, lib=lib, gracia=0)
        self.assertEqual(lib.nombres().count("stop"), 1)

    def test_fuera_de_macos_no_esta_disponible(self):
        with mock.patch.object(fe.sys, "platform", "linux"):
            self.assertFalse(fe.disponible())
            with self.assertRaises(OSError):
                fe.cargar()


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel_fse_"))
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "real", "ssh"))
        os.makedirs(os.path.join(self.d, "real", "otra"))
        open(os.path.join(self.d, "real", "hosts"), "w").close()
        os.symlink(os.path.join(self.d, "real"), os.path.join(self.d, "enlace"))       # como /etc → /private/etc
        self.real, self.enlace = os.path.join(self.d, "real"), os.path.join(self.d, "enlace")

    def test_una_carpeta_con_enlace_traduce_a_la_ruta_declarada(self):
        p = fe.Plan([self.enlace + "/ssh"])
        self.assertEqual(p.vigiladas, [self.real + "/ssh"])
        c, r, rel = p.clasificar([(self.real + "/ssh/sshd_config", 0x100), (self.real + "/ssh", 0x20000 | 0x400)])
        self.assertEqual(c, [self.enlace + "/ssh/sshd_config", self.enlace + "/ssh"])
        self.assertEqual((r, rel), ([], False))

    def test_lo_que_esta_fuera_de_las_raices_se_descarta(self):
        p = fe.Plan([self.enlace + "/ssh"])
        c, _, _ = p.clasificar([(self.real + "/otra/x", 0x100), (self.real + "/sshx", 0x100), (self.real + "/ssh2/y", 0x100), ("/otro/lugar", 0x100)])
        self.assertEqual(c, [])

    def test_un_archivo_suelto_no_hace_vigilar_su_carpeta_padre_va_a_kqueue(self):
        p = fe.Plan([self.enlace + "/hosts"])
        self.assertEqual(p.vigiladas, [])                                               # FSEvents es recursivo: no se vigila la carpeta entera por un archivo
        self.assertEqual(p.kqueue, [self.enlace + "/hosts"])                            # con la ruta declarada
        c, _, _ = p.clasificar([(self.real + "/hosts", 0x1000), (self.real + "/otro", 0x100)])
        self.assertEqual(c, [])                                                         # y lo que llegara de FSEvents no es de este plan

    def test_archivo_y_carpeta_hermanos_vigilan_solo_la_carpeta_y_el_archivo_va_a_kqueue(self):
        p = fe.Plan([self.enlace + "/hosts", self.enlace + "/ssh"])
        self.assertEqual(p.vigiladas, [self.real + "/ssh"])                             # solo la carpeta raíz, no su padre
        self.assertEqual(p.kqueue, [self.enlace + "/hosts"])
        c, _, _ = p.clasificar([(self.real + "/ssh/a", 0x100), (self.real + "/hosts", 0x100), (self.real + "/otra/b", 0x100)])
        self.assertEqual(c, [self.enlace + "/ssh/a"])

    def test_un_archivo_dentro_de_una_carpeta_raiz_lo_cubre_fsevents_y_no_va_a_kqueue(self):
        open(os.path.join(self.real, "ssh", "config"), "w").close()
        p = fe.Plan([self.real, self.real + "/ssh/config"])
        self.assertEqual(p.vigiladas, [self.real])
        self.assertEqual(p.kqueue, [])
        c, _, _ = p.clasificar([(self.real + "/ssh/config", 0x1000), (self.real + "/ssh/otro", 0x1000)])
        self.assertEqual(sorted(c), sorted([self.real + "/ssh/config", self.real + "/ssh/otro"]))

    def test_un_archivo_dentro_de_una_carpeta_raiz_declarada_con_otro_nombre_se_traduce(self):
        open(os.path.join(self.real, "ssh", "config"), "w").close()
        p = fe.Plan([self.real + "/ssh", self.enlace + "/ssh/config"])                  # el archivo se declaró por el enlace y la carpeta por la ruta real
        self.assertEqual(p.kqueue, [])
        c, _, _ = p.clasificar([(self.real + "/ssh/config", 0x1000)])
        self.assertIn(self.enlace + "/ssh/config", c)

    def test_solo_archivos_sueltos_no_dejan_nada_para_fsevents(self):
        p = fe.Plan([self.real + "/hosts", self.real + "/ssh/../hosts"])
        self.assertEqual(p.vigiladas, [])
        self.assertTrue(p.kqueue)

    def test_etc_llega_como_private_etc(self):
        """Caso de macOS: /etc es un enlace a /private/etc y la referencia usa la ruta declarada."""
        real = {"/etc/ssh": "/private/etc/ssh", "/etc": "/private/etc", "/var/folders/x": "/private/var/folders/x", "/Library/LaunchDaemons": "/Library/LaunchDaemons"}
        with mock.patch("os.path.isdir", side_effect=lambda x: x != "/etc/hosts"), mock.patch("os.path.islink", return_value=False), mock.patch("os.path.realpath", side_effect=lambda x: real.get(x, x)):
            p = fe.Plan(["/etc/ssh", "/etc/hosts", "/var/folders/x", "/Library/LaunchDaemons"])
        c, _, _ = p.clasificar([("/private/etc/ssh/sshd_config", 0x100), ("/private/etc/hosts", 0x1000), ("/private/etc/passwd", 0x1000),
                                ("/private/var/folders/x/a/b.txt", 0x100), ("/Library/LaunchDaemons/com.x.plist", 0x100)])
        self.assertEqual(c, ["/etc/ssh/sshd_config", "/var/folders/x/a/b.txt", "/Library/LaunchDaemons/com.x.plist"])
        self.assertEqual(p.vigiladas, ["/private/etc/ssh", "/Library/LaunchDaemons", "/private/var/folders/x"])        # /private/etc entero ya no: /etc/hosts va a kqueue
        self.assertEqual(p.kqueue, ["/etc/hosts"])

    def test_una_raiz_declarada_con_private_sigue_igual(self):
        with mock.patch("os.path.isdir", return_value=True), mock.patch("os.path.islink", return_value=False):
            p = fe.Plan(["/private/etc/ssh"])
        self.assertEqual(p.clasificar([("/private/etc/ssh/x", 0x100)])[0], ["/private/etc/ssh/x"])

    def test_la_barra_final_no_cambia_nada(self):
        p = fe.Plan([self.enlace + "/ssh"])
        self.assertEqual(p.clasificar([(self.real + "/ssh/", 0x20100)])[0], [self.enlace + "/ssh"])

    def test_eventos_perdidos_piden_revisar_la_parte_afectada(self):
        p = fe.Plan([self.enlace + "/ssh", self.enlace + "/otra"])
        for flag in (fe.MUST_SCAN_SUBDIRS, fe.USER_DROPPED, fe.KERNEL_DROPPED):
            with self.subTest(flag=flag):
                c, r, rel = p.clasificar([(self.real + "/ssh/sub", flag)])
                self.assertEqual((c, r, rel), ([], [self.enlace + "/ssh/sub"], False))

    def test_eventos_perdidos_en_la_carpeta_que_contiene_raices_revisan_esas_raices(self):
        p = fe.Plan([self.enlace + "/ssh", self.enlace + "/hosts"])
        _, r, _ = p.clasificar([(self.real, fe.MUST_SCAN_SUBDIRS)])
        self.assertEqual(sorted(r), sorted([self.enlace + "/ssh", self.enlace + "/hosts"]))

    def test_eventos_perdidos_sin_ruta_conocida_revisan_todas_las_raices(self):
        p = fe.Plan([self.enlace + "/ssh", self.enlace + "/hosts"])
        for ruta in ("", "/ruta/que/no/es/nuestra"):
            with self.subTest(ruta=ruta):
                _, r, _ = p.clasificar([(ruta, fe.KERNEL_DROPPED)])
                self.assertEqual(sorted(r), sorted([self.enlace + "/ssh", self.enlace + "/hosts"]))

    def test_la_raiz_cambiada_pide_relanzar_y_revisar_esa_raiz(self):
        p = fe.Plan([self.enlace + "/ssh", self.enlace + "/otra"])
        c, r, rel = p.clasificar([(self.real + "/ssh", fe.ROOT_CHANGED)])
        self.assertEqual((c, r, rel), ([], [self.enlace + "/ssh"], True))

    def test_avisos_del_propio_stream_no_son_cambios(self):
        p = fe.Plan([self.enlace + "/ssh"])
        self.assertEqual(p.clasificar([("", fe.HISTORY_DONE), (self.real + "/ssh/a", fe.EVENT_IDS_WRAPPED)]), ([], [], False))

    def test_no_se_repiten_las_rutas_de_una_tanda(self):
        p = fe.Plan([self.enlace + "/ssh"])
        c, _, _ = p.clasificar([(self.real + "/ssh/a", 0x100), (self.real + "/ssh/a", 0x1000), (self.real + "/ssh/a", 0x400)])
        self.assertEqual(c, [self.enlace + "/ssh/a"])

    def test_dos_raices_declaradas_para_la_misma_carpeta_real_dan_las_dos_rutas(self):
        p = fe.Plan([self.enlace + "/ssh", self.real + "/ssh"])
        c, _, _ = p.clasificar([(self.real + "/ssh/a", 0x100)])
        self.assertEqual(sorted(c), sorted([self.enlace + "/ssh/a", self.real + "/ssh/a"]))

    def test_raices_inexistentes_no_se_vigilan(self):
        p = fe.Plan([self.d + "/no/existe", self.d + "/no/existe/archivo"])
        self.assertEqual(p.vigiladas, [])


@unittest.skipUnless(sys.platform == "darwin", "FSEvents de verdad: solo en macOS")
class FSEventsRealTests(unittest.TestCase):
    def test_eventos_reales_con_la_ruta_declarada(self):
        self.assertTrue(fe.disponible())
        d = tempfile.mkdtemp(prefix="sentinel_fse_real_")        # en macOS vive bajo /private/var/folders: caso real de traducción
        self.addCleanup(shutil.rmtree, d, True)
        suelto = os.path.join(d, "suelto.conf")
        carpeta = os.path.join(d, "carpeta")
        os.makedirs(carpeta)
        open(suelto, "w").close()
        plan = fe.Plan([carpeta, suelto])
        self.assertEqual(plan.kqueue, [suelto])                  # el archivo suelto ya no lo vigila FSEvents
        vistos, candado, fin, listo, res = [], threading.Lock(), threading.Event(), threading.Event(), {}

        def entregar(eventos):
            c, r, rel = plan.clasificar(eventos)
            with candado:
                vistos.extend(c)

        def correr():
            try:
                fe.vigilar(plan.vigiladas, entregar, lambda: not fin.is_set(), listo=listo.set, espera=0.05)
            except BaseException as e:
                res["error"] = e
                listo.set()
        t = threading.Thread(target=correr, daemon=True)
        t.start()
        self.assertTrue(listo.wait(10))
        self.assertNotIn("error", res)

        def espera(ruta, hacer):
            hacer()
            fin_espera = time.time() + 10
            while time.time() < fin_espera:
                with candado:
                    if ruta in vistos:
                        return True
                time.sleep(0.1)
            return False
        a, b = os.path.join(carpeta, "a.txt"), os.path.join(carpeta, "b.txt")
        self.assertTrue(espera(a, lambda: open(a, "w").close()), "crear")
        self.assertTrue(espera(a, lambda: (open(a, "a").write("x"))), "modificar")
        self.assertTrue(espera(a, lambda: os.chmod(a, 0o600)), "chmod")
        self.assertTrue(espera(b, lambda: os.rename(a, b)), "renombrar (llega la ruta nueva)")
        self.assertTrue(espera(b, lambda: os.remove(b)), "borrar")
        otro = os.path.join(d, "otro.txt")
        open(otro, "w").close()
        time.sleep(2)
        with candado:
            self.assertNotIn(otro, vistos)                       # un vecino del archivo suelto no cuenta
            self.assertTrue(all(p.startswith(carpeta) for p in vistos))
        fin.set(); t.join(10)
        self.assertFalse(t.is_alive())


if __name__ == "__main__":
    unittest.main()
