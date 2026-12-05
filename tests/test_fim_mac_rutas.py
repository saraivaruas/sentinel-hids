"""macOS: /etc, /var y /tmp son enlaces a /private/...; esas rutas valen igual de graves que en Linux."""
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import fim, trabajo


class ClasificacionMacTests(unittest.TestCase):
    def test_private_etc_equivale_a_etc(self):
        for ruta in ("/private/etc/sudoers", "/private/etc/sudoers.d/ana", "/private/etc/pam.d/sudo", "/private/etc/master.passwd", "/private/etc/passwd"):
            self.assertEqual(fim.classify(ruta, []), "critical", ruta)
        for ruta in ("/private/etc/ssh/sshd_config", "/private/etc/periodic/daily/999.x", "/private/etc/sentinel/sentinel.conf", "/private/etc/hosts"):
            self.assertEqual(fim.classify(ruta, []), "high", ruta)

    def test_arranque_y_tareas_de_mac_son_altos(self):
        for ruta in ("/Library/LaunchDaemons/com.x.plist", "/Library/LaunchAgents/com.x.plist", "/Users/ana/Library/LaunchAgents/com.x.plist",
                     "/private/var/at/tabs/root", "/private/var/root/.ssh/id_ed25519", "/var/at/tabs/ana"):
            self.assertEqual(fim.classify(ruta, []), "high", ruta)

    def test_master_passwd_es_critico_tambien_sin_private(self):
        self.assertEqual(fim.classify("/etc/master.passwd", []), "critical")

    def test_no_se_normaliza_lo_que_solo_se_parece(self):
        self.assertEqual(fim.normalizar("/private/etcetera/x"), "/private/etcetera/x")
        self.assertEqual(fim.normalizar("/private/tmp/x"), "/tmp/x")
        self.assertEqual(fim.normalizar("/private/var"), "/var")
        self.assertEqual(fim.classify("/private/tmp/x", []), "medium")

    def test_es_de_sentinel_con_private(self):
        self.assertTrue(fim.es_de_sentinel("/private/etc/sentinel"))
        self.assertTrue(fim.es_de_sentinel("/private/etc/sentinel/sentinel.conf"))
        self.assertFalse(fim.es_de_sentinel("/private/etc/sudoers"))
        self.assertFalse(fim.es_de_sentinel("/private/etc/sentinelx"))


class TrabajoMacTests(unittest.TestCase):
    def test_el_modo_trabajo_no_acepta_en_silencio_un_cambio_en_private_etc_sudoers(self):
        e = Env()
        self.addCleanup(e.close)
        v = fim.Fim(e.cfg, e.alerter, e.allow)
        ruta = "/private/etc/sudoers"
        antes = {"mode": 0o440, "uid": 0, "gid": 0, "size": 10, "mtime": 1, "ino": 5, "type": "f", "sha": "a" * 64}
        core.atomic_write_json(v.path, {"created": core.iso(), "epoch": core.now(), "files": {ruta: antes}, "codigo_en": v._codigo_en()})
        despues = dict(antes, sha="b" * 64, size=40, mtime=2)
        trabajo.iniciar(2)
        with mock.patch.object(fim, "snapshot", return_value={ruta: despues}), mock.patch.object(v, "roots", return_value=[ruta]):
            res = v.scan()
        self.assertEqual([(r["path"], r["sev"]) for r in res], [(ruta, "critical")])


if __name__ == "__main__":
    unittest.main()
