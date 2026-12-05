"""Lugares de persistencia de Linux: rutas, gravedad, instalaciones existentes, excludes solo en la web y macOS."""
import os
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import fim


class RutasTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.addCleanup(self.e.close)
        linux = mock.patch.object(fim.plataforma, "ES_MAC", False)          # la lista es de Linux: en la CI de macOS estaría apagada a propósito
        linux.start(); self.addCleanup(linux.stop)

    def cfg(self, extra=""):
        self.e.cfg.read_string("[fim]\n" + extra)
        return self.e.cfg

    def test_la_lista_fija_cubre_lo_pedido(self):
        for r in ("/var/spool/cron/crontabs", "/etc/cron.weekly", "/etc/cron.monthly", "/etc/profile", "/etc/bash.bashrc", "/root/.bashrc", "/root/.zshrc",
                  "/home/*/.bash_login", "/home/*/.config/systemd/user", "/etc/xdg/autostart", "/etc/init.d", "/etc/update-motd.d", "/etc/apt/apt.conf.d",
                  "/etc/udev/rules.d", "/etc/modprobe.d", "/etc/modules-load.d", "/etc/ld.so.conf.d", "/etc/ld.so.conf", "/lib/*/security", "/usr/lib/*/security", "/lib/security"):
            self.assertIn(r, fim.PERSISTENCIA_LINUX)

    def test_se_suma_a_las_rutas_del_usuario_y_no_las_pisa(self):
        d = os.path.join(self.e.dir, "mia")
        os.makedirs(d)
        cfg = self.cfg(f"persistencia = yes\npaths = {d}\n")
        self.assertEqual(fim.persistencia(cfg)[0], fim.PERSISTENCIA_LINUX)
        self.assertIn(d, fim.raices(cfg))

    def test_persistencia_no_la_apaga_y_quitar_saca_rutas(self):
        self.assertEqual(fim.persistencia(self.cfg("persistencia = no"))[0], [])
        fijas, _ = fim.persistencia(self.cfg("persistencia = yes\npersistencia_quitar = /etc/init.d,/home/*/.zshrc"))
        self.assertNotIn("/etc/init.d", fijas)
        self.assertNotIn("/home/*/.zshrc", fijas)
        self.assertIn("/etc/udev/rules.d", fijas)

    def test_en_macos_no_se_aplican_rutas_de_linux(self):
        with mock.patch.object(fim.plataforma, "ES_MAC", True):
            self.assertEqual(fim.persistencia(self.cfg("persistencia = yes")), ([], []))

    def test_rutas_que_no_existen_se_ignoran(self):
        cfg = self.cfg("persistencia = yes\npaths = /no/existe/jamas")
        for r in fim.raices(cfg):
            self.assertTrue(os.path.lexists(r), r)

    def test_cuentas_con_shell_fuera_de_home(self):
        casa = os.path.join(self.e.dir, "srv-git")
        sin = os.path.join(self.e.dir, "srv-sin")
        os.makedirs(casa)
        os.makedirs(sin)

        def u(sh, h):
            return type("U", (), {"pw_shell": sh, "pw_dir": h})()
        usuarios = [u("/bin/bash", casa), u("/usr/sbin/nologin", sin), u("/bin/false", sin), u("/bin/bash", "/home/ana"), u("/bin/bash", "/root")]
        with mock.patch.object(fim.pwd, "getpwall", return_value=usuarios):
            self.assertEqual(fim._cuentas_con_shell(), [casa + "/.ssh"])

    def test_gravedad_coherente(self):
        for r in ("/lib/x86_64-linux-gnu/security/pam_unix.so", "/usr/lib/x86_64-linux-gnu/security/pam_x.so", "/lib/security/pam_x.so", "/etc/ld.so.conf", "/etc/ld.so.conf.d/x.conf"):
            self.assertEqual(fim.classify(r, []), "critical", r)
        for r in ("/etc/udev/rules.d/99-x.rules", "/etc/apt/apt.conf.d/99x", "/var/spool/cron/crontabs/root", "/etc/cron.weekly/x", "/home/ana/.bashrc", "/root/.bash_login",
                  "/home/ana/.config/systemd/user/x.service", "/etc/xdg/autostart/x.desktop", "/etc/init.d/x", "/etc/update-motd.d/10-x", "/etc/modprobe.d/x.conf",
                  "/etc/modules-load.d/x.conf", "/etc/bash.bashrc", "/etc/profile"):
            self.assertEqual(fim.classify(r, []), "high", r)

    def test_fedora_y_zsh(self):
        """Fedora y RHEL guardan los módulos PAM en /usr/lib64/security y los perfiles globales en /etc; Debian, los de zsh en /etc/zsh."""
        for r in ("/usr/lib64/security", "/lib64/security", "/etc/bashrc", "/etc/zsh", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/zlogin"):
            self.assertIn(r, fim.PERSISTENCIA_LINUX)
        for r in ("/usr/lib64/security/pam_unix.so", "/lib64/security/pam_x.so"):
            self.assertEqual(fim.classify(r, []), "critical", r)
        for r in ("/etc/bashrc", "/etc/zsh/zshrc", "/etc/zshrc", "/etc/zshenv", "/etc/zprofile", "/etc/zlogin"):
            self.assertEqual(fim.classify(r, []), "high", r)
        self.assertNotEqual(fim.classify("/etc/bashrc.d-no", []), "high")


class CargaTests(unittest.TestCase):
    """Una referencia hecha antes de estas rutas no debe llenarse de «archivo nuevo» al actualizar."""

    def setUp(self):
        self.e = Env()
        self.addCleanup(self.e.close)
        self.nueva = os.path.join(self.e.dir, "etc", "init.d")
        os.makedirs(self.nueva)
        self.e.write("a.txt", "a")
        self.fijas = [self.nueva]
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def parche(self):
        return mock.patch.object(fim, "persistencia", side_effect=lambda cfg: (list(self.fijas), []))

    def test_hoy_una_raiz_ausente_de_la_referencia_sale_como_archivos_nuevos(self):
        # lo que pasaba sin el arreglo: la diferencia pura ve todo lo de la raíz como «nuevo»
        antes = fim.snapshot([self.e.tree], [], 0)
        open(os.path.join(self.nueva, "x"), "w").write("1")
        despues = fim.snapshot([self.e.tree, self.nueva], [], 0)
        self.assertTrue(any(c["kind"] == "added" and c["path"].endswith("/x") for c in fim.diff(antes, despues)))

    def test_raiz_nueva_en_referencia_vieja_entra_en_silencio(self):
        self.f.init()
        base = self.f.load()
        base.pop("persistencia")                                  # referencia de la versión anterior
        core.atomic_write_json(self.f.path, base)
        x = os.path.join(self.nueva, "x")
        open(x, "w").write("1")
        with self.parche():
            self.assertEqual(self.f.scan(), [])
            self.assertIn(x, self.f.load()["files"])
            y = os.path.join(self.nueva, "y")
            open(y, "w").write("2")
            self.assertEqual([r["path"] for r in self.f.scan()], [y])        # la segunda revisión ya avisa

    def test_ruta_agregada_a_la_lista_fija_entra_en_silencio(self):
        with self.parche():
            self.f.init()
        otra = os.path.join(self.e.dir, "etc", "udev")
        os.makedirs(otra)
        open(os.path.join(otra, "r"), "w").write("1")
        self.fijas.append(otra)
        with self.parche():
            self.assertEqual(self.f.scan(), [])
            self.assertIn(os.path.join(otra, "r"), self.f.load()["files"])

    def test_ruta_conocida_que_aparece_despues_si_avisa(self):
        otra = os.path.join(self.e.dir, "etc", "cron.weekly")
        self.fijas.append(otra)
        with self.parche():
            self.f.init()                                         # ya se conocía, pero aún no existía
            os.makedirs(otra)
            open(os.path.join(otra, "mala"), "w").write("1")
            self.assertTrue(any(r["path"].endswith("/mala") for r in self.f.scan()))


class ExcludesWebTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.addCleanup(self.e.close)
        self.web = os.path.join(self.e.dir, "www")
        os.makedirs(self.web)
        self.e.cfg.set("fim", "www", self.web)
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)

    def test_log_en_ruta_critica_se_vigila_y_en_la_web_no(self):
        self.e.write("cron.d/tarea.log", "* * * * * root x")
        open(os.path.join(self.web, "app.log"), "w").write("x")
        snap = fim.snapshot([self.e.tree, self.web], self.f.excludes, 0, codigo=self.f.codigo)
        self.assertIn(os.path.join(self.e.tree, "cron.d", "tarea.log"), snap)
        self.assertNotIn(os.path.join(self.web, "app.log"), snap)

    def test_carpeta_excluida_fuera_de_la_web_se_recorre(self):
        self.e.write("cache/x.so", "m")
        snap = fim.snapshot([self.e.tree], ["*/cache/*"], 0, codigo=self.f.codigo)
        self.assertIn(os.path.join(self.e.tree, "cache", "x.so"), snap)

    def test_ds_store_se_sigue_ignorando_en_todas_partes(self):
        self.e.write("x/.DS_Store", "m")
        snap = fim.snapshot([self.e.tree], ["*/.DS_Store"], 0, codigo=self.f.codigo)
        self.assertNotIn(os.path.join(self.e.tree, "x", ".DS_Store"), snap)


if __name__ == "__main__":
    unittest.main()
