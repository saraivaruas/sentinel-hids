"""Archivos especiales (tubos, sockets, dispositivos) y enlaces a ellos: no pueden colgar al motor ni agotar la memoria.

Cada prueba corre lo probado en un hilo con tope de tiempo: si el fallo vuelve, la suite falla en lugar de colgarse."""
import os
import resource
import socket
import stat
import threading
import unittest

from helpers import Env, core
from sentinel import fim

TOPE = 15


def con_tope(fn, *a, **k):
    """Ejecuta fn en un hilo; si no termina en TOPE segundos devuelve (False, None) (el hilo colgado queda en segundo plano)."""
    res = {}
    t = threading.Thread(target=lambda: res.setdefault("v", fn(*a, **k)), daemon=True)
    t.start()
    t.join(TOPE)
    return (not t.is_alive()), res.get("v")


@unittest.skipUnless(hasattr(os, "mkfifo"), "sin mkfifo")
class EspecialesTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def tearDown(self):
        self.e.close()

    def test_un_fifo_en_carpeta_vigilada_no_cuelga_entry(self):
        p = os.path.join(self.e.tree, "tubo")
        os.mkfifo(p)
        terminó, e = con_tope(fim._entry, p, os.lstat(p), 1 << 20, None, True)
        self.assertTrue(terminó, "_entry se colgó con un FIFO")
        self.assertEqual(e["type"], "p")
        self.assertNotIn("sha", e)

    def test_un_fifo_no_cuelga_el_escaneo_y_se_registra(self):
        self.e.write("a.txt", "hola")
        self.f.init()
        os.mkfifo(os.path.join(self.e.tree, "tubo"))
        terminó, res = con_tope(self.f.scan)
        self.assertTrue(terminó, "Fim.scan se colgó con un FIFO")
        añadidos = [r for r in res if r["kind"] == "added" and r["path"].endswith("/tubo")]
        self.assertEqual(len(añadidos), 1)
        self.assertIn("FIFO", añadidos[0]["detail"])

    def test_cambiar_un_archivo_por_un_fifo_se_avisa_como_cambio_de_tipo(self):
        p = self.e.write("a.txt", "hola")
        self.f.init()
        os.remove(p)
        os.mkfifo(p)
        terminó, res = con_tope(self.f.scan)
        self.assertTrue(terminó)
        self.assertEqual([(r["kind"], os.path.basename(r["path"])) for r in res], [("type", "a.txt")])

    def test_el_sondeo_de_mac_no_abre_fifos(self):
        os.mkfifo(os.path.join(self.e.tree, "tubo"))
        terminó, r = con_tope(fim.cambios_rapidos, [self.e.tree], [], None)
        self.assertTrue(terminó, "el sondeo se colgó con un FIFO")
        self.assertEqual(r[1][os.path.join(self.e.tree, "tubo")]["type"], "p")

    def test_socket_y_dispositivos_tienen_su_propio_tipo_y_no_se_leen(self):
        s = socket.socket(socket.AF_UNIX)
        antes = os.getcwd()
        try:
            os.chdir(self.e.tree)
            s.bind("sock")
        finally:
            os.chdir(antes)
        try:
            p = os.path.join(self.e.tree, "sock")
            self.assertEqual(fim._entry(p, os.lstat(p), 1 << 20, None, True)["type"], "s")
        finally:
            s.close()
        for ruta, tipo in (("/dev/null", "c"),):
            if os.path.exists(ruta):
                e = fim._entry(ruta, os.lstat(ruta), 1 << 20, None, True)
                self.assertEqual((e["type"], "sha" in e), (tipo, False))

    def test_archivo_normal_sigue_con_su_huella(self):
        p = self.e.write("a.txt", "hola")
        e = fim._entry(p, os.lstat(p), 1 << 20, None, True)
        self.assertEqual(e["type"], "f")
        self.assertEqual(len(e["sha"]), 64)

    def test_abrir_regular_rechaza_otro_inodo_y_fifos(self):
        p = self.e.write("a.txt", "hola")
        st = os.lstat(p)
        self.assertIsNotNone(core.abrir_regular(p, st))
        os.remove(p)
        self.e.write("a.txt", "otro")                      # mismo nombre, otro archivo: no es el que se examinó
        if os.lstat(p).st_ino != st.st_ino:
            self.assertIsNone(core.abrir_regular(p, st))
        tubo = os.path.join(self.e.tree, "tubo")
        os.mkfifo(tubo)
        self.assertIsNone(core.abrir_regular(tubo))
        self.assertIsNone(core.abrir_regular(tubo, seguir_enlaces=True))


class EnlacesWebTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()

    def tearDown(self):
        self.e.close()

    @unittest.skipUnless(os.path.exists("/dev/zero"), "sin /dev/zero")
    def test_enlace_a_dev_zero_no_consume_memoria(self):
        p = os.path.join(self.e.tree, "x.php")
        os.symlink("/dev/zero", p)
        # tope de memoria del proceso: si se intentara leer /dev/zero entero, saltaría MemoryError en vez de llenar el equipo
        antes = resource.getrlimit(resource.RLIMIT_AS)
        try:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (2 << 30, antes[1]))
            except (ValueError, OSError):
                pass
            terminó, r = con_tope(fim.scan_content, p, ["php"], 2_000_000, self.e.cfg)
        finally:
            resource.setrlimit(resource.RLIMIT_AS, antes)
        self.assertTrue(terminó)
        self.assertEqual(r, [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "sin mkfifo")
    def test_enlace_a_fifo_o_fifo_con_extension_php_no_cuelga(self):
        tubo = os.path.join(self.e.tree, "t")
        os.mkfifo(tubo)
        os.symlink(tubo, os.path.join(self.e.tree, "x.php"))
        os.mkfifo(os.path.join(self.e.tree, "y.php"))
        for n in ("x.php", "y.php"):
            terminó, r = con_tope(fim.scan_content, os.path.join(self.e.tree, n), ["php"], 2_000_000, self.e.cfg)
            self.assertTrue(terminó, n)
            self.assertEqual(r, [])

    def test_enlace_a_php_regular_con_puerta_trasera_se_detecta(self):
        real = self.e.write("real.txt", "<?php eval(base64_decode($_POST['x'])); ?>")
        os.symlink(real, os.path.join(self.e.tree, "x.php"))
        terminó, r = con_tope(fim.scan_content, os.path.join(self.e.tree, "x.php"), ["php"], 2_000_000, self.e.cfg)
        self.assertTrue(terminó)
        self.assertTrue(r)

    def test_archivo_mayor_que_el_tope_no_se_lee(self):
        p = self.e.write("grande.php", "<?php eval(base64_decode($_POST['x'])); " + "a" * 5000)
        self.assertEqual(fim.scan_content(p, ["php"], 1000, self.e.cfg), [])


if __name__ == "__main__":
    unittest.main()
