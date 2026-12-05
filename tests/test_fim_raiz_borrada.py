import os
import shutil
import unittest

from helpers import Env
from sentinel import fim


class RaizBorradaTests(unittest.TestCase):
    def test_borrar_una_raiz_entera_se_avisa_como_eliminada(self):
        e = Env(); self.addCleanup(e.close)
        raiz = os.path.join(e.dir, "sudoers.d")
        os.makedirs(raiz)
        e.cfg.set("fim", "paths", raiz)
        f = fim.Fim(e.cfg, e.alerter, e.allow)
        a = os.path.join(raiz, "ops"); open(a, "w").write("ops ALL=(ALL) NOPASSWD: ALL\n")
        f.init()
        self.assertEqual(f.scan(), [])
        shutil.rmtree(raiz)
        tipos = {(r["kind"], r["path"]) for r in f.scan()}
        self.assertIn(("removed", a), tipos)
        self.assertIn(("removed", raiz), tipos)

    def test_lo_que_ya_no_se_declara_se_sigue_ignorando(self):
        e = Env(); self.addCleanup(e.close)
        otra = os.path.join(e.dir, "otra"); os.makedirs(otra)
        open(os.path.join(otra, "x"), "w").write("x")
        e.cfg.set("fim", "paths", e.tree + "," + otra)
        f = fim.Fim(e.cfg, e.alerter, e.allow)
        f.init()
        e.cfg.set("fim", "paths", e.tree)               # el usuario la quitó de la configuración: no es un borrado
        self.assertEqual(f.scan(), [])

    def test_alcance_con_comodines(self):
        dentro = fim.alcance(["/etc/cron.d"], ["/etc/cron.d", "/home/*/.bashrc", "/home/*/.config/systemd/user", "/root/.ssh"])
        for p in ("/etc/cron.d", "/etc/cron.d/x", "/home/ana/.bashrc", "/home/ana/.config/systemd/user", "/home/ana/.config/systemd/user/a.service", "/root/.ssh/authorized_keys", "/root/.ssh"):
            self.assertTrue(dentro(p), p)
        for p in ("/etc/cron.daily/x", "/home/ana/.profile", "/home/ana/.config/otra/x", "/etc/cron.dx", "/root/.sshx/a"):
            self.assertFalse(dentro(p), p)


if __name__ == "__main__":
    unittest.main()
