import os
import threading
import unittest
from unittest import mock

from helpers import Env, core


class BanBackendTests(unittest.TestCase):
    def _ban(self, backend, ip="203.0.113.9"):
        e = Env()
        e.cfg.set("ban", "backend", backend)
        b = core.Banner(e.cfg, e.alerter, e.allow)
        calls = []
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=lambda c, t=20: (calls.append(c) or (0, ""))):
            ok = b.ban(ip, "prueba", 3600)
            b.bans[ip]["until"] = 0
            b.expire()
        e.close()
        return ok, calls

    def test_firewalld_con_caducidad_propia(self):
        ok, calls = self._ban("firewalld")
        self.assertTrue(ok); self.assertEqual(calls[0][0], "firewall-cmd")
        self.assertIn("--timeout=3600", calls[0]); self.assertIn('source address="203.0.113.9"', calls[0][1])
        self.assertEqual(len(calls), 1)                                      # al caducar no hace falta deshacer nada

    def test_iptables_bloquea_y_al_caducar_borra_la_regla(self):
        ok, calls = self._ban("iptables")
        self.assertTrue(ok); self.assertEqual(calls[0][:4], ["iptables", "-I", "INPUT", "1"]); self.assertEqual(calls[1][:3], ["iptables", "-D", "INPUT"])

    def test_iptables_ipv6(self):
        ok, calls = self._ban("iptables", "2001:db8::5")
        self.assertEqual(calls[0][0], "ip6tables")

    def test_crowdsec(self):
        ok, calls = self._ban("crowdsec"); self.assertEqual(calls[0][:3], ["cscli", "decisions", "add"]); self.assertIn("--reason", calls[0]); self.assertEqual(len(calls), 1)

    def _ufw(self, ip, previas=()):
        """ufw simulado: recuerda sus reglas y responde a «show added» como el real."""
        e = Env(); self.addCleanup(e.close)
        e.cfg.set("ban", "backend", "ufw")
        reglas, calls = list(previas), []
        def run(c, t=20):
            calls.append(c)
            if c == ["ufw", "show", "added"]:
                return 0, "Added user rules (see 'ufw status' for running firewall):\n" + "".join(r + "\n" for r in reglas)
            if c[:2] == ["ufw", "prepend"]:
                reglas.insert(0, f"ufw deny from {c[4]} comment 'sentinel'")
            if c[:2] == ["ufw", "delete"]:
                reglas[:] = [r for r in reglas if f" from {c[4]}" not in r]
            return 0, ""
        parches = (mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run))
        for p in parches:
            p.start(); self.addCleanup(p.stop)
        return core.Banner(e.cfg, e.alerter, e.allow), reglas, calls

    def test_ufw_bloquea_ipv4_e_ipv6_y_al_caducar_borra_solo_lo_suyo(self):
        for ip in ("203.0.113.9", "2001:db8::5"):
            b, reglas, calls = self._ufw(ip, ["ufw allow 22/tcp"])
            self.assertTrue(b.ban(ip, "prueba", 3600))
            self.assertIn(["ufw", "prepend", "deny", "from", ip, "to", "any", "comment", "sentinel"], calls)
            b.bans[ip]["until"] = 0; b.expire()
            self.assertEqual(reglas, ["ufw allow 22/tcp"]); mock.patch.stopall()

    def test_si_ufw_no_responde_al_caducar_se_reintenta(self):
        b, reglas, _ = self._ufw("203.0.113.9")
        b.ban("203.0.113.9", "prueba", 3600); b.bans["203.0.113.9"]["until"] = 0
        with mock.patch.object(core, "run", return_value=(1, "ufw ocupado")), mock.patch.object(core.shutil, "which", return_value="/usr/sbin/ufw"):
            self.assertEqual(b.expire(), [])
        self.assertIn("203.0.113.9", b.bans)
        self.assertEqual(b.expire(), ["203.0.113.9"]); self.assertEqual(reglas, [])

    def test_ufw_no_toca_una_regla_del_usuario(self):
        for regla in ("ufw deny from 203.0.113.9", "ufw allow from 203.0.113.9 comment 'oficina'", "ufw allow log from 203.0.113.9", "ufw deny log-all from 203.0.113.9"):
            b, reglas, calls = self._ufw("203.0.113.9", [regla])
            self.assertFalse(b.ban("203.0.113.9", "prueba", 3600)); b.unban("203.0.113.9")
            self.assertEqual(reglas, [regla]); self.assertEqual([c for c in calls if c[1] in ("prepend", "delete")], []); mock.patch.stopall()

    def test_ufw_no_borra_la_regla_si_el_usuario_la_hizo_suya(self):
        b, reglas, _ = self._ufw("203.0.113.9")
        b.ban("203.0.113.9", "prueba", 3600)
        reglas[:] = ["ufw deny from 203.0.113.9 comment 'para siempre'"]
        b.bans["203.0.113.9"]["until"] = 0; b.expire()
        self.assertEqual(len(reglas), 1)

    def test_deteccion_automatica(self):
        e = Env()
        try:
            b = core.Banner(e.cfg, e.alerter, e.allow)
            fake = lambda activos, tiene: (mock.patch.object(core, "run", side_effect=lambda c, t=20: (0, "active\n" if c[-1] in activos else "inactive\n")),
                                           mock.patch.object(core.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}" if n in tiene else None))
            linux = mock.patch.object(core.plataforma, "ES_MAC", False)
            linux.start(); self.addCleanup(linux.stop)
            for activos, tiene, esperado in (({"crowdsec"}, {"cscli", "firewall-cmd"}, "crowdsec"), ({"firewalld"}, {"firewall-cmd"}, "firewalld"), (set(), {"iptables"}, "iptables"), (set(), set(), "none")):
                p1, p2 = fake(activos, tiene)
                with p1, p2:
                    e.cfg.set("ban", "backend", "auto")
                    self.assertEqual(b.backend(), esperado)
        finally:
            e.close()

    def test_macos_elige_pf(self):
        e = Env()
        try:
            e.cfg.set("ban", "backend", "auto")
            with mock.patch.object(core.plataforma, "ES_MAC", True), mock.patch.object(core.shutil, "which", return_value="/sbin/pfctl"):
                self.assertEqual(core.Banner(e.cfg, e.alerter, e.allow).backend(), "pf")
        finally:
            e.close()


class ListaCompartidaTests(unittest.TestCase):
    """El vigilante y los comandos de la terminal usan la misma lista: ninguno puede pisar lo del otro."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.e.cfg.set("ban", "backend", "iptables")
        self.reglas, self.calls = set(), []
        for p in (mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=self.iptables),
                  mock.patch.object(core.shutil, "which", side_effect=lambda n: "/sbin/iptables" if n == "iptables" else None)):      # igual en cualquier equipo
            p.start(); self.addCleanup(p.stop)

    def iptables(self, c, t=20):
        self.calls.append(c)
        ip = c[c.index("-s") + 1] if "-s" in c else ""
        if "-I" in c:
            self.reglas.add(ip)
        elif "-D" in c:
            self.reglas.discard(ip)
        elif "-C" in c:
            return (0 if ip in self.reglas else 1), ""
        return 0, ""

    def banner(self):
        return core.Banner(self.e.cfg, self.e.alerter, self.e.allow)

    def test_no_se_pisan_los_bloqueos_ni_las_liberaciones(self):
        vigilante, terminal = self.banner(), self.banner()
        vigilante.ban("203.0.113.9", "a", 3600)
        terminal.ban("203.0.113.10", "b", 3600)
        vigilante.ban("203.0.113.11", "c", 3600)
        self.assertEqual(sorted(core.read_json(vigilante.path)), ["203.0.113.10", "203.0.113.11", "203.0.113.9"])
        terminal.unban("203.0.113.9")
        vigilante.ban("203.0.113.12", "d", 3600)
        self.assertNotIn("203.0.113.9", core.read_json(vigilante.path))                    # no resucita lo liberado
        self.assertEqual(self.reglas, {"203.0.113.10", "203.0.113.11", "203.0.113.12"})

    def test_se_ve_un_cambio_aunque_el_archivo_conserve_fecha_y_tamano(self):
        a, b = self.banner(), self.banner()
        a.ban("203.0.113.9", "a", 3600)
        antes = os.stat(a.path)
        with open(a.path, "r+", encoding="utf-8") as f:                            # mismo archivo, mismo tamaño
            texto = f.read(); f.seek(0); f.write(texto.replace("203.0.113.9", "203.0.113.8"))
        os.utime(a.path, ns=(antes.st_atime_ns, antes.st_mtime_ns))
        for lista in (a, b):
            lista.ban("203.0.113.10", "x", 3600)
        self.assertEqual(sorted(core.read_json(a.path)), ["203.0.113.10", "203.0.113.8"])

    def test_el_candado_solo_lo_puede_abrir_su_dueno(self):
        b = self.banner()
        os.makedirs(os.path.dirname(b.path), exist_ok=True)
        with open(b.path + ".lock", "w"):
            pass
        os.chmod(b.path + ".lock", 0o644)
        b.ban("203.0.113.9", "a", 3600)
        self.assertEqual(os.stat(b.path + ".lock").st_mode & 0o777, 0o600)

    def test_cambios_simultaneos_desde_varios_hilos(self):
        listas = [self.banner() for _ in range(4)]
        hilos = [threading.Thread(target=lambda b=b, n=n: [b.ban(f"203.0.113.{n * 20 + i}", "x", 3600) for i in range(8)]) for n, b in enumerate(listas)]
        for h in hilos:
            h.start()
        for h in hilos:
            h.join()
        self.assertEqual(len(core.read_json(listas[0].path)), 32)

    def test_tras_reiniciar_iptables_se_repone_una_sola_vez(self):
        b = self.banner(); b.ban("203.0.113.9", "a", 3600)
        self.assertEqual(b.reafirmar(), [])                                                 # sigue puesta: no se duplica
        self.reglas.clear()
        self.assertEqual(b.reafirmar(), ["203.0.113.9"]); self.assertEqual(self.reglas, {"203.0.113.9"})


class TrasRestaurarTests(unittest.TestCase):
    """Volver a una copia de las reglas no puede perder los bloqueos vigentes ni resucitar los que ya no lo están."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.reglas = set()
        for p in (mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=self.sistema),
                  mock.patch.object(core.shutil, "which", side_effect=lambda n: f"/sbin/{n}" if n in ("iptables", "ufw") else None)):
            p.start(); self.addCleanup(p.stop)

    def sistema(self, c, t=20):
        if c[:3] == ["ufw", "show", "added"]:
            return 0, "".join(f"ufw deny from {ip} comment 'sentinel'\n" for ip in sorted(self.reglas)) + "ufw deny from 198.51.100.7\n"
        if c[:2] == ["ufw", "prepend"]:
            self.reglas.add(c[4])
        elif c[:2] == ["ufw", "delete"]:
            self.reglas.discard(c[4])
        elif c[1:3] == ["-S", "INPUT"]:
            return 0, "-P INPUT ACCEPT\n" + "".join(f'-A INPUT -s {ip}/32 -m comment --comment sentinel -j DROP\n' for ip in sorted(self.reglas)) + "-A INPUT -s 198.51.100.7/32 -j DROP\n"
        elif "-I" in c:
            self.reglas.add(c[c.index("-s") + 1])
        elif "-D" in c:
            self.reglas.discard(c[c.index("-s") + 1])
        return 0, ""

    def test_repone_lo_vigente_y_quita_lo_que_ya_no(self):
        for motor in ("ufw", "iptables"):
            self.e.cfg.set("ban", "backend", motor)
            b = core.Banner(self.e.cfg, self.e.alerter, self.e.allow)
            b.ban("203.0.113.9", "x", 3600)
            self.reglas = {"203.0.113.50"}                       # lo que traía la copia: un bloqueo ya terminado y sin el vigente
            self.assertEqual(len(b.resincronizar(motor)), 2, motor)
            self.assertEqual(self.reglas, {"203.0.113.9"}, motor)
            self.assertEqual(b.resincronizar(motor), [], motor)
            b.unban("203.0.113.9"); self.reglas = set()


class PfTests(unittest.TestCase):
    """pf simulado: recuerda si las reglas están cargadas, si está encendido y qué IPs hay en la tabla."""

    def setUp(self):
        self.e = Env()
        self.e.cfg.set("ban", "backend", "pf")
        self.principal, self.cargado, self.encendido, self.tabla, self.calls = 'anchor "com.apple/*" all\n', False, False, set(), []
        hay_pf = mock.patch.object(core.shutil, "which", side_effect=lambda n: "/sbin/pfctl" if n == "pfctl" else None)    # igual en cualquier equipo
        for p in (hay_pf, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=self.pfctl)):
            p.start(); self.addCleanup(p.stop)
        self.b = core.Banner(self.e.cfg, self.e.alerter, self.e.allow)

    def tearDown(self):
        self.e.close()

    def pfctl(self, c, t=20):
        self.calls.append(c)
        if c == ["pfctl", "-sr"]:
            return 0, self.principal
        if c == ["pfctl", "-s", "info"]:
            return 0, "Status: Enabled" if self.encendido else "Status: Disabled"
        if c == ["pfctl", "-E"]:
            self.encendido = True
        elif c[-1] == "-sr":
            return 0, "block drop in quick from <sentinel> to any\n" if self.cargado else ""
        elif "-f" in c and "-a" in c:
            self.cargado = True
        elif "add" in c:
            self.tabla.add(c[-1])
        elif "delete" in c:
            self.tabla.discard(c[-1])
        return 0, ""

    def test_bloquea_corta_conexiones_y_libera_al_caducar(self):
        self.assertTrue(self.b.ban("203.0.113.9", "prueba", 3600))
        self.assertTrue(self.cargado and self.encendido)
        self.assertEqual(self.tabla, {"203.0.113.9"}); self.assertIn(["pfctl", "-k", "203.0.113.9"], self.calls)
        self.b.bans["203.0.113.9"]["until"] = 0
        self.b.expire()
        self.assertEqual(self.tabla, set())

    def test_no_recarga_si_ya_esta_listo(self):
        self.b.ban("203.0.113.9", "prueba", 3600)
        self.calls.clear()
        self.b.ban("203.0.113.10", "prueba", 3600)
        self.assertNotIn(["pfctl", "-E"], self.calls); self.assertFalse([c for c in self.calls if "-f" in c])

    def test_repone_los_bloqueos_tras_reiniciar(self):
        self.b.ban("203.0.113.9", "prueba", 3600)
        self.cargado, self.encendido, self.tabla = False, False, set()
        self.assertEqual(self.b.reafirmar(), ["203.0.113.9"])
        self.assertTrue(self.cargado and self.encendido); self.assertEqual(self.tabla, {"203.0.113.9"})

    def test_avisa_si_alguien_apago_pf_con_bloqueos_vigentes_y_lo_vuelve_a_encender(self):
        self.b.ban("203.0.113.9", "prueba", 3600)
        self.encendido = False                                               # «pfctl -d»: las reglas y la tabla siguen, pero no filtran
        self.b.reafirmar()
        self.assertTrue(self.encendido); self.assertIn("pf_apagado", [x["kind"] for x in self.e.events()])

    def test_tras_reiniciar_no_se_confunde_con_pf_apagado_a_mano(self):
        self.b.ban("203.0.113.9", "prueba", 3600)
        self.cargado, self.encendido, self.tabla = False, False, set()       # un reinicio borra todo
        self.b.reafirmar()
        self.assertNotIn("pf_apagado", [x["kind"] for x in self.e.events()])

    def test_no_repone_lo_liberado_desde_otro_proceso(self):
        self.b.ban("203.0.113.9", "prueba", 3600)
        core.Banner(self.e.cfg, self.e.alerter, self.e.allow).unban("203.0.113.9")
        self.assertEqual(self.b.reafirmar(), []); self.assertEqual(self.tabla, set())

    def test_si_pf_no_incluye_el_ancla_avisa_y_no_finge(self):
        self.principal = "block drop all\n"
        self.assertFalse(self.b.ban("203.0.113.9", "prueba", 3600))
        self.assertEqual(self.b.bans, {})
        self.assertIn("fallo", [x["kind"] for x in self.e.events()])
        self.assertNotIn(["pfctl", "-f", "/etc/pf.conf"], self.calls)        # no pisa reglas ajenas


if __name__ == "__main__":
    unittest.main()
