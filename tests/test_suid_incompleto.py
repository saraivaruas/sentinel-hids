import unittest
from unittest import mock

from helpers import Env, core
from sentinel import hostcheck

BASE_VACIA = {"listeners": {}, "usb": [], "modules": [], "accounts": {"users": [], "uid0": [], "empty": []}, "suid": []}


class SuidIncompletoTests(unittest.TestCase):
    def test_si_find_se_pasa_del_tope_sale_un_evento_medio(self):
        e = Env(); self.addCleanup(e.close)
        self.addCleanup(setattr, hostcheck, "SUID_INCOMPLETO", False)
        hc = hostcheck.HostCheck(e.cfg, e.alerter, e.allow)
        with mock.patch.object(hostcheck.plataforma, "ES_MAC", False), mock.patch.object(hostcheck.core, "run", return_value=(127, "timed out")):
            self.assertEqual(hostcheck.suid_files(["/usr"]), [])
        self.assertTrue(hostcheck.SUID_INCOMPLETO)
        core.atomic_write_json(hc.path, BASE_VACIA)
        with mock.patch.object(hc, "snapshot", return_value=dict(BASE_VACIA)), \
             mock.patch.object(hostcheck, "proc_scan", return_value=[]), mock.patch.object(hostcheck, "input_readers", return_value=[]), \
             mock.patch.object(hostcheck, "suspicious_connections", return_value=[]), mock.patch.object(hostcheck, "hidden_pids", return_value=[]):
            evs = hc.run(deep=True)
        inc = [x for x in evs if x.kind == "suid_incompleto"]
        self.assertEqual(len(inc), 1)
        self.assertEqual(inc[0].sev, "medium")


if __name__ == "__main__":
    unittest.main()
