import unittest
from unittest import mock

from helpers import Env, core
from sentinel import cli, hostcheck


class AceptarUnUsbOUnModuloTests(unittest.TestCase):
    def test_solo_se_acepta_lo_indicado(self):
        e = Env(); self.addCleanup(e.close)
        hc = hostcheck.HostCheck(e.cfg, e.alerter, e.allow)
        core.atomic_write_json(hc.path, {"listeners": {}, "usb": ["1:1 Teclado"], "modules": ["ext4"], "accounts": {"users": [], "uid0": [], "empty": []}})
        a = cli.argparse.Namespace(action="host", paths=[], solo=None, usb=["2:2 Memoria -rara"], modulo=["vfat"])
        with mock.patch.object(cli, "build", return_value=(e.cfg, e.alerter, e.allow, e.banner)):
            self.assertEqual(cli.cmd_baseline(a), 0)
        base = core.read_json(hc.path)
        self.assertEqual(base["usb"], ["1:1 Teclado", "2:2 Memoria -rara"])
        self.assertEqual(base["modules"], ["ext4", "vfat"])
        self.assertEqual(base["listeners"], {})

    def test_la_linea_de_comandos_acepta_valores_con_guion(self):
        vistos = []

        def cmd_baseline(a):
            vistos.append(a); return 0
        with mock.patch.object(cli, "cmd_baseline", cmd_baseline), mock.patch.object(cli, "gate", return_value=None):
            cli.main(["baseline", "host", "--usb=-raro 1:2", "--modulo=vfat"])
        self.assertEqual((vistos[0].usb, vistos[0].modulo), (["-raro 1:2"], ["vfat"]))


if __name__ == "__main__":
    unittest.main()
