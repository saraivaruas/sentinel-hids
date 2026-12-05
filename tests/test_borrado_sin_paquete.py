"""Un programa en marcha cuyo ejecutable se borró: «reinicio pendiente» solo si se explica (paquete, snap, Flatpak); si no, aviso alto."""
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import hostcheck, pkgcheck, plataforma

INDICE = {"/usr/lib/claude-desktop/claude-desktop": "0", "/usr/bin/python3.12": "0", "/usr/sbin/cron": "0"}
EXEC_DIRS = ["/tmp", "/var/tmp", "/dev/shm", "/run/user"]


def escanear(exe, comm="prog", mac=False, indice=INDICE):
    with mock.patch.object(plataforma, "tiene_proc", return_value=True), mock.patch.object(plataforma, "ES_MAC", mac), \
         mock.patch.object(hostcheck, "_procesos_proc", return_value=[("4242", comm, exe, lambda: False)]), mock.patch.object(pkgcheck, "index", return_value=indice):
        return [(p["sev"], p["kind"]) for p in hostcheck.proc_scan(EXEC_DIRS, [], set())]


class LinuxTests(unittest.TestCase):
    def test_de_un_paquete_es_reinicio_pendiente(self):
        self.assertEqual(escanear("/usr/lib/claude-desktop/claude-desktop (deleted)", "claude-desktop"), [("low", "reinicio_pendiente")])
        self.assertEqual(escanear("/usr/bin/python3.12 (deleted)", "python3"), [("low", "reinicio_pendiente")])

    def test_sin_paquete_es_alto_en_cualquier_carpeta(self):
        for exe in ("/opt/cosa/bin/cosa", "/usr/local/bin/cosa", "/root/.cache/cosa", "/var/lib/cosa/cosa", "/root/.local/share/cosa", "/usr/bin/no-existe-en-dpkg"):
            self.assertEqual(escanear(exe + " (deleted)"), [("high", "borrado_sin_paquete")], exe)

    def test_el_mensaje_dice_que_no_existe_ni_es_de_un_paquete(self):
        with mock.patch.object(plataforma, "tiene_proc", return_value=True), mock.patch.object(plataforma, "ES_MAC", False), mock.patch.object(pkgcheck, "index", return_value=INDICE), \
             mock.patch.object(hostcheck, "_procesos_proc", return_value=[("7", "cosa", "/opt/cosa/cosa (deleted)", lambda: False)]):
            msg = hostcheck.proc_scan(EXEC_DIRS, [], set())[0]["msg"]
        self.assertIn("ya no existe en el disco", msg)
        self.assertIn("no es de ningún paquete", msg)
        self.assertIn("/opt/cosa/cosa", msg)

    def test_snap_y_flatpak_tienen_su_propio_gestor(self):
        for exe in ("/snap/firefox/4321/usr/lib/firefox/firefox", "/var/lib/snapd/snap/code/99/usr/share/code/code", "/var/lib/flatpak/app/org.x.Y/current/active/files/bin/y"):
            self.assertEqual(escanear(exe + " (deleted)"), [("low", "reinicio_pendiente")], exe)

    def test_programas_del_usuario_que_se_actualizan_solos_siguen_en_bajo(self):
        for exe in ("/home/ana/.local/share/flatpak/app/x/bin/x", "/home/ana/.config/google-chrome/x/chrome", "/home/ana/.npm-global/lib/node_modules/a/bin/a",
                    "/home/ana/proyecto/.cache/build/bin/a", "/home/ana/.cargo/bin/a"):
            self.assertEqual(escanear(exe + " (deleted)"), [("low", "reinicio_pendiente")], exe)

    def test_lo_borrado_de_cache_o_local_share_del_usuario_es_medio(self):
        for exe in ("/home/ana/.cache/puppeteer/chrome/chrome", "/home/ana/.cache/x", "/home/ana/.local/share/JetBrains/Toolbox/bin/jetbrains-toolbox",
                    "/home/ana/.cache/yarn/v6/node_modules/a/bin/a", "/Users/ana/.local/share/x/x"):
            self.assertEqual(escanear(exe + " (deleted)"), [("medium", "borrado_en_cache")], exe)
        self.assertEqual(escanear("/Users/ana/.cache/x (deleted)", mac=True), [("medium", "borrado_en_cache")])

    def test_el_aviso_medio_pide_revisarlo_si_no_se_actualizo_nada(self):
        with mock.patch.object(plataforma, "tiene_proc", return_value=True), mock.patch.object(plataforma, "ES_MAC", False), mock.patch.object(pkgcheck, "index", return_value=INDICE), \
             mock.patch.object(hostcheck, "_procesos_proc", return_value=[("7", "x", "/home/ana/.cache/x/x (deleted)", lambda: False)]):
            msg = hostcheck.proc_scan(EXEC_DIRS, [], set())[0]["msg"]
        self.assertIn("/home/ana/.cache/x/x", msg)
        self.assertNotIn("(deleted)", msg)
        self.assertIn("si no actualizaste una aplicación, revísalo", msg)

    def test_el_aviso_medio_es_un_estado_que_no_se_repite(self):
        self.assertIn("borrado_en_cache", core.ESTADOS_FIJOS)

    def test_lo_borrado_en_temporales_o_en_el_home_sigue_siendo_alto(self):
        self.assertEqual(escanear("/tmp/.x/a (deleted)"), [("high", "ejecuta_desde_temporal")])
        self.assertEqual(escanear("/home/ana/Descargas/a (deleted)"), [("high", "binario_borrado")])

    def test_sin_base_de_dpkg_no_se_adivina(self):
        self.assertEqual(escanear("/opt/cosa/cosa (deleted)", indice={}), [("low", "reinicio_pendiente")])

    def test_un_programa_que_existe_no_avisa(self):
        self.assertEqual(escanear("/opt/cosa/cosa"), [])


class MacTests(unittest.TestCase):
    def test_carpetas_del_sistema_son_reinicio_pendiente(self):
        for exe in ("/usr/libexec/trustd", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "/Applications/Foo.app/Contents/MacOS/Foo", "/opt/homebrew/Cellar/x/1.0/bin/x"):
            self.assertEqual(escanear(exe + " (deleted)", mac=True), [("low", "reinicio_pendiente")], exe)

    def test_fuera_de_esas_carpetas_es_alto(self):
        self.assertEqual(escanear("/opt/cosa/cosa (deleted)", mac=True), [("high", "borrado_sin_paquete")])
        self.assertEqual(escanear("/Library/Cosa/cosa (deleted)", mac=True), [("high", "borrado_sin_paquete")])
        self.assertEqual(escanear("/Users/ana/Descargas/a (deleted)", mac=True), [("high", "binario_borrado")])
        self.assertEqual(escanear("/private/var/folders/xx/T/a (deleted)", mac=True), [("high", "binario_borrado")])

    def test_la_lista_de_ps_marca_como_borrado_lo_que_ya_no_esta(self):
        from sentinel import procmac

        def run(cmd, timeout=10):
            return 0, "507 /opt/cosa/cosa\n"
        with mock.patch.object(plataforma, "tiene_proc", return_value=False), mock.patch.object(plataforma, "ES_MAC", True), mock.patch.object(core, "run", run), \
             mock.patch.object(procmac, "ruta_real", lambda pid: "/opt/cosa/cosa"), mock.patch("os.path.exists", return_value=False):
            r = hostcheck.proc_scan(EXEC_DIRS, [], set())
        self.assertEqual([(p["kind"], p["comm"]) for p in r], [("borrado_sin_paquete", "cosa")])


class ConfianzaTests(unittest.TestCase):
    def test_un_programa_de_confianza_declarado_no_avisa_en_el_monitor(self):
        e = Env()
        try:
            e.cfg.set("excepciones", "programas", "cosa") if e.cfg.has_section("excepciones") else (e.cfg.add_section("excepciones"), e.cfg.set("excepciones", "programas", "cosa"))
            e.cfg.set("excepciones", "carpetas_programas", "/opt/cosa/*")
            hc = hostcheck.HostCheck(e.cfg, e.alerter, e.allow)
            base = {"listeners": {}, "usb": [], "modules": [], "accounts": {"users": [], "uid0": [], "empty": []}}
            core.atomic_write_json(hc.path, base)

            def pasada(exe, kind="borrado_sin_paquete"):
                hallazgo = {"sev": "high", "kind": kind, "msg": "m " + exe, "pid": 1, "comm": "cosa", "exe": exe}
                with mock.patch.object(hostcheck, "listeners", return_value={}), mock.patch.object(hostcheck, "accounts", return_value=base["accounts"]), \
                     mock.patch.object(hostcheck, "proc_scan", return_value=[hallazgo]), mock.patch.object(hostcheck, "input_readers", return_value=[]), \
                     mock.patch.object(hostcheck, "suspicious_connections", return_value=[]), mock.patch.object(hostcheck, "usb_devices", return_value=[]), \
                     mock.patch.object(hostcheck, "kernel_modules", return_value=[]), mock.patch("sentinel.equipo.indicios_shell_reversa", return_value=[]):
                    return [ev.kind for ev in hc.run()]
            self.assertEqual(pasada("/opt/cosa/cosa (deleted)"), [])
            self.assertEqual(pasada("/opt/otra/cosa (deleted)"), ["borrado_sin_paquete"])
            self.assertEqual(pasada("/opt/cosa/cosa (deleted)", "borrado_en_cache"), [])          # también calla el aviso medio de ~/.cache
            self.assertEqual(pasada("/opt/otra/cosa (deleted)", "borrado_en_cache"), ["borrado_en_cache"])
        finally:
            e.close()


if __name__ == "__main__":
    unittest.main()
