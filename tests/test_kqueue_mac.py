"""kqueue para archivos sueltos en macOS: en Linux con un `select` falso (descriptores reales, eventos inyectados) y, en macOS, con kqueue de verdad."""
import os
import queue
import select
import sys
import tempfile
import shutil
import threading
import time
import unittest

import helpers  # noqa: F401  (pone la raíz del proyecto en sys.path)
from sentinel import kqueue_mac as kq


class Evento:
    def __init__(self, ident, fflags=0, filter=None, flags=0):
        self.ident, self.fflags, self.filter, self.flags = ident, fflags, filter, flags


class FalsaCola:
    def __init__(self):
        self.registros: list[Evento] = []                 # lo registrado con control(cambios, 0, 0)
        self.cola: "queue.Queue[list[Evento]]" = queue.Queue()
        self.cerrada = False

    def control(self, cambios, n, tiempo=None):
        if cambios:
            self.registros.extend(cambios)
            return []
        try:
            return self.cola.get(timeout=tiempo or 0)
        except queue.Empty:
            return []

    def close(self):
        self.cerrada = True


class FalsoSelect:
    KQ_FILTER_VNODE = -4
    KQ_EV_ADD = 0x1
    KQ_EV_CLEAR = 0x20
    KQ_NOTE_DELETE = 0x1
    KQ_NOTE_WRITE = 0x2
    KQ_NOTE_EXTEND = 0x4
    KQ_NOTE_ATTRIB = 0x8
    KQ_NOTE_LINK = 0x10
    KQ_NOTE_RENAME = 0x20
    KQ_NOTE_REVOKE = 0x40
    kevent = Evento

    def __init__(self):
        self.cola = FalsaCola()

    def kqueue(self):
        return self.cola


ARCHIVO = FalsoSelect.KQ_NOTE_WRITE | FalsoSelect.KQ_NOTE_EXTEND | FalsoSelect.KQ_NOTE_ATTRIB | FalsoSelect.KQ_NOTE_DELETE | FalsoSelect.KQ_NOTE_RENAME | FalsoSelect.KQ_NOTE_LINK | FalsoSelect.KQ_NOTE_REVOKE
CARPETA = FalsoSelect.KQ_NOTE_WRITE | FalsoSelect.KQ_NOTE_DELETE | FalsoSelect.KQ_NOTE_RENAME | FalsoSelect.KQ_NOTE_REVOKE


def esperar(cond, seg=5.0):
    limite = time.time() + seg
    while time.time() < limite:
        if cond():
            return True
        time.sleep(0.01)
    return False


def abierto(fd):
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


class Base(unittest.TestCase):
    def setUp(self):
        self.d = os.path.realpath(tempfile.mkdtemp(prefix="sentinel_kq_")); self.addCleanup(shutil.rmtree, self.d, True)
        self.entregas: list[list[str]] = []
        self.corre = threading.Event(); self.corre.set()
        self.hilo = None
        self.excepcion: list[BaseException] = []

    def ruta(self, nombre):
        return os.path.join(self.d, nombre)

    def crea(self, nombre, texto="x"):
        with open(self.ruta(nombre), "w") as f:
            f.write(texto)
        return self.ruta(nombre)

    def arranca(self, archivos, sel, entregar=None, **kw):
        listo = threading.Event(); self.listo = listo

        def hilo():
            try:
                kq.vigilar_archivos(archivos, entregar or self.entregas.append, self.corre.is_set, listo=listo.set, sel=sel, espera=0.02, **kw)
            except BaseException as e:
                self.excepcion.append(e)
        self.hilo = threading.Thread(target=hilo, daemon=True); self.hilo.start()
        self.addCleanup(self.para)
        self.assertTrue(listo.wait(5))

    def para(self):
        self.corre.clear()
        if self.hilo:
            self.hilo.join(5)

    def todas(self):
        return [r for e in list(self.entregas) for r in e]


class ConSelectFalsoTests(Base):
    def setUp(self):
        super().setUp()
        self.sel = FalsoSelect()

    def registros(self):
        return self.sel.cola.registros

    def ident_de(self, notas, desde=0):
        return [r.ident for r in self.registros()[desde:] if r.fflags == notas]

    def test_registra_los_archivos_y_su_carpeta_con_las_notas_y_banderas_pedidas(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        regs = self.registros()
        self.assertEqual(len(regs), 2)                                    # la carpeta padre y el archivo
        for r in regs:
            self.assertEqual(r.filter, FalsoSelect.KQ_FILTER_VNODE)
            self.assertEqual(r.flags, FalsoSelect.KQ_EV_ADD | FalsoSelect.KQ_EV_CLEAR)
        self.assertEqual(sorted(r.fflags for r in regs), sorted([ARCHIVO, CARPETA]))
        self.assertEqual(self.entregas, [])                               # al arrancar no se entrega nada

    def test_un_evento_del_archivo_entrega_su_ruta_declarada(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        fd = self.ident_de(ARCHIVO)[0]
        self.sel.cola.cola.put([Evento(fd, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [a]))

    def test_un_enlace_simbolico_no_se_abre(self):
        a = self.crea("a")
        os.symlink(a, self.ruta("enlace"))
        self.arranca([self.ruta("enlace")], self.sel)
        self.assertEqual(self.ident_de(ARCHIVO), [])                      # solo la carpeta
        self.assertEqual(len(self.registros()), 1)

    def test_un_fifo_en_lugar_del_archivo_no_cuelga_la_vigilancia(self):
        fifo = self.ruta("zshrc")
        os.mkfifo(fifo)                                                   # abrirlo sin O_NONBLOCK esperaría a un escritor para siempre
        self.arranca([fifo], self.sel)                                    # falla si `listo` no llega en 5 s
        self.assertEqual(self.ident_de(ARCHIVO), [])                      # no se abre: lo cubre su carpeta
        self.assertEqual(len(self.registros()), 1)
        carpeta = self.ident_de(CARPETA)[0]
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [fifo]))          # un cambio en la carpeta igual lo entrega para revisar
        self.assertEqual(self.ident_de(ARCHIVO), [])

    def test_un_archivo_que_no_existe_no_se_abre_y_aparece_por_la_carpeta(self):
        a = self.crea("a")
        c = self.ruta("c")
        self.arranca([a, c], self.sel)
        self.assertEqual(len(self.ident_de(ARCHIVO)), 1)
        carpeta = self.ident_de(CARPETA)[0]
        self.crea("c")
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: sorted(self.todas()) == sorted([a, c])))        # entrega todos los de esa carpeta
        self.assertEqual(len(self.ident_de(ARCHIVO)), 2)                  # y ya vigila el nuevo

    def test_borrar_un_archivo_lo_entrega_y_lo_cierra(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        fd, carpeta = self.ident_de(ARCHIVO)[0], self.ident_de(CARPETA)[0]
        os.remove(a)
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [a]))
        self.assertTrue(esperar(lambda: not abierto(fd)))                 # ya no queda el descriptor del archivo borrado

    def test_el_reemplazo_atomico_reabre_el_archivo(self):
        a = self.crea("a", "viejo")
        self.arranca([a], self.sel)
        antes = len(self.registros())
        fd = self.ident_de(ARCHIVO)[0]
        tmp = self.crea("a.tmp", "nuevo")
        os.replace(tmp, a)                                                # lo que hace un editor al guardar
        self.sel.cola.cola.put([Evento(fd, FalsoSelect.KQ_NOTE_DELETE)])
        self.assertTrue(esperar(lambda: self.todas() == [a]))
        nuevos = self.ident_de(ARCHIVO, antes)
        self.assertEqual(len(nuevos), 1)                                  # se registró de nuevo, con el inodo nuevo
        self.sel.cola.cola.put([Evento(nuevos[0], FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [a, a]))
        # el descriptor nuevo apunta al archivo nuevo
        self.assertEqual(os.fstat(nuevos[0]).st_ino, os.stat(a).st_ino)

    def test_el_reemplazo_tambien_se_nota_por_la_carpeta(self):
        a = self.crea("a", "viejo")
        self.arranca([a], self.sel)
        antes = len(self.registros())
        carpeta = self.ident_de(CARPETA)[0]
        os.replace(self.crea("a.tmp", "nuevo"), a)
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: len(self.ident_de(ARCHIVO, antes)) == 1))        # inodo distinto: se reabre
        self.assertEqual(self.todas(), [a])

    def test_borrar_y_recrear(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        antes = len(self.registros())
        fd, carpeta = self.ident_de(ARCHIVO)[0], self.ident_de(CARPETA)[0]
        os.remove(a)
        self.sel.cola.cola.put([Evento(fd, FalsoSelect.KQ_NOTE_DELETE)])
        self.assertTrue(esperar(lambda: self.todas() == [a]))
        self.crea("a", "otra vez")
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [a, a]))
        self.assertEqual(len(self.ident_de(ARCHIVO, antes)), 1)           # el recreado vuelve a vigilarse

    def test_un_archivo_cambiado_por_un_enlace_simbolico_se_cierra(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        fd, carpeta = self.ident_de(ARCHIVO)[0], self.ident_de(CARPETA)[0]
        antes = len(self.registros())
        os.remove(a); os.symlink("/etc/hostname", a)
        self.sel.cola.cola.put([Evento(carpeta, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: self.todas() == [a]))             # se entrega (fim.scan verá que ahora es un enlace)
        self.assertEqual(self.ident_de(ARCHIVO, antes), [])               # pero no se abre el enlace
        self.assertTrue(esperar(lambda: not abierto(fd)))

    def test_una_carpeta_que_aparece_despues_se_vigila_con_el_reintento(self):
        carpeta = self.ruta("luego")
        a = os.path.join(carpeta, "a")
        self.arranca([a], self.sel, reintento=0.05)
        self.assertEqual(self.registros(), [])
        os.mkdir(carpeta); self.crea("luego/a")
        self.assertTrue(esperar(lambda: a in self.todas() and len(self.registros()) == 2))     # la carpeta y el archivo

    def test_al_salir_se_cierra_todo(self):
        a = self.crea("a")
        self.arranca([a], self.sel)
        fds = [r.ident for r in self.registros()]
        self.assertTrue(all(abierto(fd) for fd in fds))
        self.para()
        self.assertEqual(self.excepcion, [])
        self.assertFalse(any(abierto(fd) for fd in fds))
        self.assertTrue(self.sel.cola.cerrada)

    def test_una_excepcion_del_callback_no_escapa(self):
        a = self.crea("a")
        vistas = []

        def entregar(rutas):
            vistas.append(rutas)
            raise RuntimeError("falla a propósito")
        self.arranca([a], self.sel, entregar)
        fd = self.ident_de(ARCHIVO)[0]
        self.sel.cola.cola.put([Evento(fd, FalsoSelect.KQ_NOTE_WRITE)])
        self.sel.cola.cola.put([Evento(fd, FalsoSelect.KQ_NOTE_WRITE)])
        self.assertTrue(esperar(lambda: len(vistas) == 2))                # sigue vigilando después de la excepción
        self.assertTrue(self.hilo.is_alive())
        self.assertEqual(self.excepcion, [])

    def test_sin_archivos_lanza_oserror(self):
        with self.assertRaises(OSError):
            kq.vigilar_archivos([], print, lambda: True, sel=self.sel)

    def test_si_no_se_puede_crear_la_cola_lanza_oserror_y_no_avisa_listo(self):
        class SinCola(FalsoSelect):
            def kqueue(self):
                raise OSError("sin kqueue")
        listo = []
        with self.assertRaises(OSError):
            kq.vigilar_archivos([self.crea("a")], print, lambda: True, listo=lambda: listo.append(1), sel=SinCola())
        self.assertEqual(listo, [])


@unittest.skipUnless(sys.platform == "darwin", "kqueue real: solo en macOS")
class KqueueRealTests(Base):
    def esperar_ruta(self, ruta, desde=0, seg=5):
        return esperar(lambda: ruta in [r for e in list(self.entregas)[desde:] for r in e], seg)

    def test_los_cambios_de_un_archivo_suelto_entregan_su_ruta_declarada(self):
        a = self.crea("a", "uno\n")
        self.arranca([a], None)
        time.sleep(0.3)
        n = len(self.entregas)
        with open(a, "a") as f:                                           # agregar al final
            f.write("dos\n")
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        os.chmod(a, 0o600)
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        tmp = self.crea("a.tmp", "atomico\n")
        os.replace(tmp, a)                                                # reemplazo atómico
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        time.sleep(0.3)
        with open(a, "a") as f:                                           # el archivo nuevo también se vigila
            f.write("tres\n")
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        os.remove(a)                                                      # borrar
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        time.sleep(0.3)
        self.crea("a", "recreado\n")                                      # y recrear
        self.assertTrue(self.esperar_ruta(a, n))
        n = len(self.entregas)
        time.sleep(0.3)
        with open(a, "a") as f:
            f.write("otra\n")
        self.assertTrue(self.esperar_ruta(a, n))
        self.assertEqual(self.excepcion, [])


if __name__ == "__main__":
    unittest.main()
