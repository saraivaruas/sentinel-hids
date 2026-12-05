"""package_update_running: llamarse «apt» no basta; hace falta ser root y que el ejecutable real sea el de la herramienta (I3)."""
import os
import shutil
import tempfile
import unittest

from sentinel import pin


class ProcFalso(unittest.TestCase):
    def setUp(self):
        self.proc = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.proc, True)

    def proceso(self, pid, comm, exe, uid="0", cmdline=None, euid=None):
        d = os.path.join(self.proc, str(pid)); os.makedirs(d)
        with open(os.path.join(d, "comm"), "w") as f:
            f.write(comm + "\n")
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\t{comm}\nUid:\t{uid}\t{uid if euid is None else euid}\t{uid}\t{uid}\n")
        os.symlink(exe, os.path.join(d, "exe"))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(("\x00".join(cmdline or [exe]) + "\x00").encode())

    def corre(self):
        return pin.package_update_running(self.proc)

    def test_sin_procesos_no(self):
        self.assertFalse(self.corre())

    def test_comm_apt_con_un_ejecutable_que_no_es_el_real_no_cuenta(self):
        self.proceso(100, "apt", "/usr/bin/sleep", cmdline=["apt", "1000"])
        self.assertFalse(self.corre())
        self.proceso(101, "dpkg", "/tmp/dpkg")
        self.proceso(102, "apt-get", "/home/usuario/apt-get")
        self.assertFalse(self.corre())

    def test_un_uid_que_no_es_root_no_cuenta(self):
        self.proceso(110, "apt", "/usr/bin/apt", uid="1000")
        self.assertFalse(self.corre())

    def test_uid_efectivo_distinto_de_root_no_cuenta(self):
        self.proceso(111, "apt", "/usr/bin/apt", uid="0", euid="1000")
        self.assertFalse(self.corre())

    def test_casos_reales_de_apt_y_dpkg(self):
        for pid, comm, exe in ((120, "apt", "/usr/bin/apt"), (121, "apt-get", "/usr/bin/apt-get"), (122, "aptitude", "/usr/bin/aptitude"),
                               (123, "dpkg", "/usr/bin/dpkg"), (124, "needrestart", "/usr/sbin/needrestart"), (125, "dpkg", "/usr/bin/dpkg (deleted)")):
            with self.subTest(exe):
                p = tempfile.mkdtemp(); self.addCleanup(shutil.rmtree, p, True)
                self.proc = p
                self.proceso(pid, comm, exe)
                self.assertTrue(self.corre())

    def test_unattended_upgrade_real(self):
        self.proceso(130, "unattended-upgr", "/usr/bin/python3.10", cmdline=["/usr/bin/python3", "/usr/bin/unattended-upgrade", "--download-only"])
        self.assertTrue(self.corre())

    def test_el_servicio_unattended_upgrade_shutdown_no_cuenta(self):
        self.proceso(131, "unattended-upgr", "/usr/bin/python3.10", cmdline=["/usr/bin/python3", "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"])
        self.assertFalse(self.corre())

    def test_python_cualquiera_no_cuenta_como_unattended_upgrade(self):
        self.proceso(132, "unattended-upgr", "/tmp/python3", cmdline=["/tmp/python3", "/usr/bin/unattended-upgrade"])
        self.proceso(133, "unattended-upgr", "/usr/bin/python3.10", cmdline=["/usr/bin/python3", "/tmp/malo.py", "/usr/bin/unattended-upgrade"])
        self.assertFalse(self.corre())

    def test_unattended_upgrade_de_un_usuario_no_cuenta(self):
        self.proceso(134, "unattended-upgr", "/usr/bin/python3.10", uid="1000", cmdline=["/usr/bin/python3", "/usr/bin/unattended-upgrade"])
        self.assertFalse(self.corre())

    def test_needrestart_es_un_script_de_perl(self):
        self.proceso(140, "needrestart", "/usr/bin/perl", cmdline=["/usr/bin/perl", "-w", "/usr/sbin/needrestart", "-m", "u"])
        self.assertTrue(self.corre())

    def test_perl_cualquiera_o_de_un_usuario_no_cuenta_como_needrestart(self):
        self.proceso(141, "needrestart", "/usr/bin/perl", cmdline=["/usr/bin/perl", "/tmp/x.pl"])
        self.proceso(142, "needrestart", "/usr/bin/perl", uid="1000", cmdline=["/usr/bin/perl", "/usr/sbin/needrestart"])
        self.assertFalse(self.corre())

    def test_un_proceso_que_desaparece_no_rompe_la_busqueda(self):
        os.makedirs(os.path.join(self.proc, "150"))          # sin status ni exe, como un proceso que acaba de terminar
        self.proceso(151, "apt", "/usr/bin/apt")
        self.assertTrue(self.corre())


if __name__ == "__main__":
    unittest.main()
