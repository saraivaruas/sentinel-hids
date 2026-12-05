import tempfile
import unittest
from unittest import mock

from helpers import core
from sentinel import firewall, ui
from sentinel.firewall import ufw

TXT = "[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 80/tcp                     ALLOW IN    Anywhere\n[ 3] 443/tcp                    ALLOW IN    Anywhere\n"
SSH = {"ports": [22], "sessions": ["203.0.113.5"]}


def aplicar(restrict="", probar=0, sin_prueba=False, origen=None, keep_ssh=None):
    """firewall.apply con ufw simulado, sin ejecutar nada: devuelve (registro, órdenes que se habrían ejecutado)."""
    calls = []

    def run(cmd, timeout=20):
        calls.append(cmd)
        return 0, TXT if cmd[:3] == ["ufw", "status", "numbered"] else ""
    cfg = core.load_config()
    if restrict:
        cfg.set("firewall", "restrict", restrict)
    if keep_ssh:
        cfg.set("firewall", "keep_ssh", keep_ssh)
    # ufw es de Linux: en un Mac (la CI corre también ahí) el código tomaría el camino de pf, que tiene sus propias pruebas (MacTests)
    with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
         mock.patch.object(firewall.plataforma, "ES_MAC", False), mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True), mock.patch.object(firewall, "ssh_ports", return_value=SSH), \
         mock.patch.object(firewall.shutil, "which", return_value="/usr/bin/x"), mock.patch.object(firewall.os.path, "isdir", return_value=True), \
         mock.patch.dict("os.environ", {"SENTINEL_STATE": d}):
        log = firewall.apply(cfg, state_dir=d, conf_dirs=[], probar=probar, sin_prueba=sin_prueba, origen=origen)
    return log, calls


def cambios(calls):
    return [c for c in calls if c[:2] in (["ufw", "allow"], ["ufw", "limit"]) or c[:3] == ["ufw", "--force", "delete"] or c[:2] == ["ufw", "default"] or c[0] == "systemd-run"]


class ModoPruebaObligatorioTests(unittest.TestCase):
    def test_limitar_ssh_sin_modo_prueba_se_niega(self):
        log, calls = aplicar("22=100.64.0.0/10", origen=("100.64.1.1", 22))
        self.assertIn("No se aplicó nada", log[0]); self.assertIn("--probar", log[0]); self.assertEqual(cambios(calls), [])

    def test_con_modo_prueba_se_aplica(self):
        log, calls = aplicar("22=100.64.0.0/10", probar=90, origen=("100.64.1.1", 22))
        self.assertTrue(any("A PRUEBA" in ln for ln in log)); self.assertTrue(any(c[0] == "systemd-run" for c in calls))

    def test_la_opcion_explicita_permite_sin_prueba(self):
        log, calls = aplicar("22=100.64.0.0/10", sin_prueba=True, origen=("100.64.1.1", 22))
        self.assertFalse(any("No se aplicó nada" in ln for ln in log)); self.assertTrue(cambios(calls))

    def test_un_plan_que_no_toca_ssh_no_exige_prueba(self):
        log, calls = aplicar("", origen=("100.64.1.1", 22))
        self.assertFalse(any("--probar" in ln for ln in log))

    def test_cerrar_ssh_tambien_exige_prueba(self):
        log, calls = aplicar(keep_ssh="no")
        self.assertIn("--probar", log[0]); self.assertEqual(cambios(calls), [])

    def test_el_panel_siempre_pide_prueba_y_no_puede_saltarsela(self):
        for cuerpo in ({"name": "fw_aplicar"}, {"name": "fw_aplicar", "endurecer": True}, {"name": "fw_aplicar", "se_lo_que_hago": True}):
            orden = ui.build_action(cuerpo)
            self.assertIn("--probar", orden); self.assertNotIn("--se-lo-que-hago", orden)


class MacTests(unittest.TestCase):
    def test_en_mac_limitar_ssh_sin_prueba_tambien_se_niega(self):
        cfg = core.load_config(); cfg.set("firewall", "restrict", "22=100.64.0.0/10")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(firewall.plataforma, "ES_MAC", True), \
             mock.patch.object(firewall.pf_mac, "ssh_ports", return_value={"ports": [22], "sessions": []}), mock.patch.object(firewall.pf_mac, "apply") as aplicar_pf, \
             mock.patch.dict("os.environ", {"SENTINEL_STATE": d}):
            log = firewall.apply(cfg, origen=None)
            self.assertIn("--probar", log[0]); aplicar_pf.assert_not_called()
            firewall.apply(cfg, probar=90, origen=None); aplicar_pf.assert_called_once()


class SesionActualTests(unittest.TestCase):
    def test_origen_desde_el_entorno(self):
        self.assertEqual(firewall.origen_sesion_ssh({"SSH_CONNECTION": "203.0.113.5 50000 192.0.2.1 2222"}), ("203.0.113.5", 2222))
        self.assertEqual(firewall.origen_sesion_ssh({"SSH_CLIENT": "203.0.113.5 50000 22"}), ("203.0.113.5", 22))
        self.assertIsNone(firewall.origen_sesion_ssh({}, who="jorge :0 2026-12-05 09:00 (:0)\n"))

    def test_origen_desde_who_cuando_sudo_quita_el_entorno(self):
        who = "jorge pts/0 2026-12-05 10:00 (203.0.113.5)\nana pts/1 2026-12-05 10:01 (198.51.100.9)\n"
        self.assertEqual(firewall.origen_sesion_ssh({}, who=who), ("203.0.113.5", None))

    def test_se_niega_si_la_ip_de_la_sesion_queda_fuera(self):
        log, calls = aplicar("22=100.64.0.0/10", probar=90, origen=("203.0.113.5", 22))
        self.assertIn("203.0.113.5", log[0]); self.assertIn("no podrías abrir otra", log[0]); self.assertEqual(cambios(calls), [])

    def test_se_niega_aunque_se_pida_sin_prueba(self):
        log, calls = aplicar("22=100.64.0.0/10", sin_prueba=True, origen=("203.0.113.5", 22))
        self.assertIn("no podrías abrir otra", log[0]); self.assertEqual(cambios(calls), [])

    def test_sigue_si_la_ip_esta_permitida(self):
        log, calls = aplicar("22=203.0.113.0/24", probar=90, origen=("203.0.113.5", 22))
        self.assertFalse(any("No se aplicó nada" in ln for ln in log))

    def test_sin_sesion_ssh_no_se_comprueba_nada(self):
        log, calls = aplicar("22=100.64.0.0/10", probar=90, origen=None)
        self.assertFalse(any("No se aplicó nada" in ln for ln in log))

    def test_sesion_por_otro_puerto_no_se_ve_afectada(self):
        self.assertEqual(firewall.sesion_queda_fuera(("203.0.113.5", 2200), {22: ["100.64.0.0/10"]}, set(), {22}), "")

    def test_un_puerto_ssh_cerrado_deja_fuera_a_la_sesion(self):
        self.assertIn("cierra el puerto SSH 22", firewall.sesion_queda_fuera(("203.0.113.5", 22), {}, {22}, {22}))

    def test_ipv6_permitida_y_no_permitida(self):
        self.assertEqual(firewall.sesion_queda_fuera(("2001:db8::5", 22), {22: ["2001:db8::/32"]}, set(), {22}), "")
        self.assertNotEqual(firewall.sesion_queda_fuera(("2001:db8::5", 22), {22: ["10.0.0.0/8"]}, set(), {22}), "")


class TextoDelPlanTests(unittest.TestCase):
    def test_no_promete_que_las_sesiones_se_mantienen_sin_matices(self):
        p = firewall.plan(ufw.parse_rules(TXT), {"allow_tcp": [80, 443], "allow_udp": [], "keep_ssh": True, "restrict": {}}, SSH)
        linea = next(ln for ln in firewall.describe(p, "ufw") if ln.startswith("Sesiones SSH"))
        self.assertIn("la conexión abierta sigue", linea); self.assertIn("una nueva solo entrará", linea); self.assertNotIn("(se mantienen)", linea)


if __name__ == "__main__":
    unittest.main()
