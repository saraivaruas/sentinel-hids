import os
import tempfile
import unittest
from unittest import mock

from helpers import core
from sentinel import firewall
from sentinel.firewall import exposure, iptables, ufw

_ENV_ANTES = {}


def setUpModule():
    """Hermético: estas pruebas no deben leer el /etc/sentinel/sentinel.conf real del equipo (los valores por defecto son los que se prueban)."""
    _ENV_ANTES["c"] = os.environ.get("SENTINEL_CONF")
    os.environ["SENTINEL_CONF"] = os.path.join(tempfile.gettempdir(), "sentinel-no-existe.conf")
    p = mock.patch.object(firewall.plataforma, "ES_MAC", False); p.start(); unittest.addModuleCleanup(p.stop)      # ufw e iptables, también en la CI de Mac


def tearDownModule():
    if _ENV_ANTES.get("c") is None:
        os.environ.pop("SENTINEL_CONF", None)
    else:
        os.environ["SENTINEL_CONF"] = _ENV_ANTES["c"]


UFW = """Estado: activo

     Hasta                      Acción      Desde
     -----                      ------      -----
[ 1] 5001/tcp                   DENY IN     Anywhere
[ 2] Anywhere on lo             ALLOW IN    Anywhere
[ 3] Anywhere                   DENY IN     192.168.0.5
[ 4] 80/tcp                     ALLOW IN    Anywhere
[ 5] 1234                       ALLOW IN    127.0.0.1
[ 6] 2222/tcp                   ALLOW IN    Anywhere                   # sentinel-senuelo
[ 7] 5900/tcp                   ALLOW IN    Anywhere                   # sentinel-senuelo
[ 8] 9200/tcp                   ALLOW IN    10.0.0.7
[ 9] 80/tcp (v6)                ALLOW IN    Anywhere (v6)
[10] 2222/tcp (v6)              ALLOW IN    Anywhere (v6)              # sentinel-senuelo
"""
SSHD = 'LISTEN 0 128 0.0.0.0:2200 0.0.0.0:* users:(("sshd",pid=9,fd=3))\nLISTEN 0 128 0.0.0.0:9200 0.0.0.0:* users:(("java",pid=8,fd=3))\n'


CONF = {"backend": "auto", "allow_tcp": [80, 443], "allow_udp": [], "keep_ssh": True}
IPT = """-P INPUT ACCEPT
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 2222 -m comment --comment "sentinel-senuelo" -j ACCEPT
-A INPUT -s 10.0.0.7/32 -p tcp -m tcp --dport 9200 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 3306 -j DROP
"""


class UfwFalso:
    """Un ufw con memoria que numera como el real: primero las reglas IPv4 y después las IPv6."""

    def __init__(self, texto):
        lineas = [l.split("]", 1)[1].strip() for l in texto.splitlines() if l.startswith("[")]
        self.v4 = [l for l in lineas if "(v6)" not in l]
        self.v6 = [l for l in lineas if "(v6)" in l]
        self.calls, self.borradas = [], []

    def texto(self):
        return "Estado: activo\n\n" + "".join(f"[{n:2}] {l}\n" for n, l in enumerate(self.v4 + self.v6, 1))

    def reglas(self):
        return {(r["to"], r["from"]) for r in ufw.parse_rules(self.texto())}

    def run(self, cmd, timeout=20):
        self.calls.append(cmd)
        if cmd[:3] == ["ufw", "status", "numbered"]:
            return 0, self.texto()
        if cmd[:2] in (["ufw", "allow"], ["ufw", "limit"]) and len(cmd) == 3:
            accion = cmd[1].upper()
            self.v4.append(f"{cmd[2]:<27}{accion} IN    Anywhere")
            self.v6.append(f"{cmd[2] + ' (v6)':<27}{accion} IN    Anywhere (v6)")
        if cmd[:3] == ["ufw", "--force", "delete"]:
            i = int(cmd[3]) - 1
            lista = self.v4 if i < len(self.v4) else self.v6
            self.borradas.append(ufw.parse_rules(self.texto())[i]["to"])
            del lista[i if lista is self.v4 else i - len(self.v4)]
        return 0, ""


class FirewallTests(unittest.TestCase):
    def plan(self, txt=UFW, ssh=None, conf=CONF, out=True):
        return firewall.plan(ufw.parse_rules(txt), conf, ssh or {"ports": [], "sessions": []}, out)

    def test_parseo_ufw(self):
        r = ufw.parse_rules(UFW)
        self.assertEqual(len(r), 10)
        self.assertEqual(r[5]["port"], 2222); self.assertEqual(r[5]["comment"], "sentinel-senuelo"); self.assertTrue(r[9]["v6"]); self.assertEqual(r[1]["iface"], "lo")

    def test_plan_cierra_senuelos_y_abre_443(self):
        p = self.plan()
        self.assertEqual([r["id"] for r in p["remove"]], [6, 7, 10]); self.assertEqual(p["missing"], [443])
        self.assertEqual([r["id"] for r in p["review"]], [8])
        self.assertIn(5, [r["id"] for r in p["keep"]])

    def test_puertos_permitidos_son_configurables(self):
        p = self.plan(conf=dict(CONF, allow_tcp=[80, 443, 5900]))
        self.assertNotIn(7, [r["id"] for r in p["remove"]]); self.assertIn(5900, p["keep_ports"])

    def test_mantiene_ssh_si_el_equipo_lo_sirve(self):
        ssh = firewall.ssh_ports(ss_text=SSHD)
        self.assertEqual(ssh["ports"], [2200])
        p = self.plan(ssh=ssh)
        self.assertIn(2200, p["missing"]); self.assertEqual(p["keep_ports"], [80, 443, 2200])
        self.assertTrue(any("SSH" in l for l in firewall.describe(p, "ufw")))
        self.assertNotIn(2200, self.plan(ssh=ssh, conf=dict(CONF, keep_ssh=False))["keep_ports"])

    def test_ssh_por_socket_se_reconoce(self):
        def run(cmd, timeout=20):
            if cmd[:2] == ["systemctl", "is-active"]:
                return (0 if cmd[2] == "ssh.socket" else 3), ""
            if cmd[:2] == ["systemctl", "show"]:
                return 0, "Listen=[::]:2222 (Stream)\n"
            return 0, 'LISTEN 0 4096 *:2222 *:* users:(("systemd",pid=1,fd=40))\n' if "-tlnpH" in cmd else ""
        with mock.patch.object(core, "run", side_effect=run):
            self.assertEqual(firewall.ssh_ports()["ports"], [2222])

    def test_perfil_openssh_no_se_cierra_si_se_sirve_ssh(self):
        txt = "[ 1] OpenSSH                    ALLOW IN    Anywhere\n[ 2] Nginx Full                 ALLOW IN    Anywhere\n[ 3] Samba                      ALLOW IN    Anywhere\n[ 4] OpenSSH (v6)               ALLOW IN    Anywhere (v6)\n"
        perfiles = {"OpenSSH": "Port:\n  22/tcp\n", "Nginx Full": "Puertos:\n  80,443/tcp\n", "Samba": "Ports:\n  137,138/udp\n  139,445/tcp\n"}
        def run(cmd, timeout=20):
            if cmd[:3] == ["ufw", "app", "info"]:
                return 0, f"Profile: {cmd[3]}\nTitle: x\nDescription: puerto 9999\n\n" + perfiles[cmd[3]]
            return 0, txt
        with mock.patch.object(core, "run", side_effect=run):
            reglas, _ = ufw.rules()
        p = firewall.plan(reglas, CONF, {"ports": [22], "sessions": []})
        self.assertEqual([r["id"] for r in p["keep"]], [1, 2, 4]); self.assertEqual([r["id"] for r in p["remove"]], [3]); self.assertEqual(p["missing"], [])

    def test_lo_que_no_se_sabe_interpretar_no_se_cierra(self):
        txt = ("[ 1] MiPrograma                 ALLOW IN    Anywhere\n[ 2] 20:25/tcp                  ALLOW IN    Anywhere\n[ 3] 192.168.1.5 22/tcp         ALLOW IN    Anywhere\n"
               "[ 4] 6000:6007/tcp              ALLOW IN    Anywhere\n[ 5] Anywhere                   ALLOW IN    Anywhere\n")
        with mock.patch.object(core, "run", side_effect=lambda c, t=20: (1, "ERROR") if c[:2] == ["ufw", "app"] else (0, txt)):
            reglas, _ = ufw.rules()
        p = firewall.plan(reglas, CONF, {"ports": [22], "sessions": []})
        self.assertEqual([r["id"] for r in p["review"]], [1, 2, 3])                     # el rango 20:25 incluye SSH
        self.assertEqual([r["id"] for r in p["remove"]], [4, 5])

    def test_un_limite_de_intentos_del_usuario_se_conserva(self):
        txt = "[ 1] 22/tcp                     LIMIT IN    Anywhere\n[ 2] 80/tcp                     ALLOW IN    Anywhere\n[ 3] 443/tcp                    ALLOW IN    Anywhere\n"
        calls = []
        def run(cmd, timeout=20):
            calls.append(cmd); return 0, txt if cmd[:3] == ["ufw", "status", "numbered"] else ""
        ssh = {"ports": [22], "sessions": []}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
             mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True), mock.patch.object(firewall, "ssh_ports", return_value=ssh):
            log = firewall.apply(core.load_config(), state_dir=d, conf_dirs=[])
        self.assertEqual([c for c in calls if c[:2] in (["ufw", "allow"], ["ufw", "limit"], ["ufw", "--force"])], [])
        self.assertFalse(any("se había perdido" in ln for ln in log))

    def test_sin_saliente_no_aplica(self):
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(ufw, "rules", return_value=(ufw.parse_rules(UFW), "")), \
             mock.patch.object(ufw, "outgoing_allowed", return_value=False), mock.patch.object(core, "run", return_value=(0, "")) as run, mock.patch.object(firewall, "pick", return_value=ufw):
            self.assertIn("No se aplicó nada", firewall.apply(core.load_config())[0])
            self.assertTrue(all(c.args[0][0] == "ss" or c.args[0][:2] in (["systemctl", "is-active"], ["systemctl", "show"]) for c in run.call_args_list))      # solo lee; no cambia reglas

    def test_aplica_en_orden_y_con_copia(self):
        falso = UfwFalso(UFW)
        calls, run = falso.calls, falso.run
        with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
             mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True):
            f = os.path.join(d, "user.rules"); open(f, "w").write("x")
            log = firewall.apply(core.load_config(), state_dir=d, conf_dirs=[f])
            self.assertTrue(any(n.startswith("firewall-copia-") for n in os.listdir(d)))
        self.assertTrue(log[0].startswith("Copia"))
        ufw_calls = [c for c in calls if c[0] == "ufw" and c[1] in ("allow", "--force")]
        self.assertEqual(ufw_calls[0], ["ufw", "allow", "443/tcp"])
        self.assertEqual(falso.borradas, ["2222/tcp (v6)", "5900/tcp", "2222/tcp"])

    def test_abrir_puertos_no_hace_borrar_otra_regla(self):
        falso = UfwFalso(UFW + "[11] 5900/tcp (v6)              ALLOW IN    Anywhere (v6)\n[12] 22/tcp (v6)                ALLOW IN    Anywhere (v6)\n")
        conf = dict(CONF, allow_tcp=[22, 80, 443, 8443])
        antes = falso.reglas()
        p = firewall.plan(ufw.parse_rules(falso.texto()), conf, {"ports": [], "sessions": []})
        with mock.patch.object(core, "run", side_effect=falso.run):
            for puerto in p["missing"]:
                ufw.allow(puerto)                       # cada puerto nuevo desplaza la numeración de todas las reglas IPv6
            res = ufw.delete_all(p["remove"])
        self.assertTrue(all(rc == 0 for _, rc, _ in res))
        sobran = {(r["to"], r["from"]) for r in p["remove"]}
        self.assertEqual(sorted(antes - falso.reglas()), sorted(sobran))
        self.assertIn(("22/tcp (v6)", "Anywhere (v6)"), falso.reglas()); self.assertIn(("443/tcp", "Anywhere"), falso.reglas())

    def test_una_regla_que_ya_no_esta_no_se_borra_por_numero(self):
        falso = UfwFalso(UFW)
        r = ufw.parse_rules(UFW)[6]                     # 5900/tcp
        falso.v4 = [x for x in falso.v4 if not x.startswith("5900/")]
        antes = falso.reglas()
        with mock.patch.object(core, "run", side_effect=falso.run):
            (_, rc, o), = ufw.delete_all([r])
        self.assertEqual((rc, falso.reglas()), (1, antes)); self.assertIn("no se borró", o)

    def test_iptables(self):
        r = iptables.parse_rules(IPT)
        self.assertEqual([x["port"] for x in r], [80, 2222, 9200, 3306])
        p = firewall.plan(r, CONF, {"ports": [], "sessions": []})
        self.assertEqual([x["port"] for x in p["remove"]], [2222]); self.assertEqual([x["port"] for x in p["review"]], [9200]); self.assertEqual(p["missing"], [443])
        calls = []
        with mock.patch.object(core, "run", side_effect=lambda c, t=20: (calls.append(c) or (0, ""))), mock.patch("shutil.which", return_value="/sbin/x"):
            iptables.delete_all(p["remove"])
        self.assertEqual(calls[0], ["iptables", "-D", "INPUT", "-p", "tcp", "-m", "tcp", "--dport", "2222", "-m", "comment", "--comment", "sentinel-senuelo", "-j", "ACCEPT"])

    def test_iptables_endurecer_deja_pasar_lo_local_antes_del_drop(self):
        calls = []
        def run(c, t=20):
            calls.append(c); return 0, "-P INPUT ACCEPT\n" if c[1] == "-S" else ""
        with mock.patch.object(core, "run", side_effect=run), mock.patch("shutil.which", side_effect=lambda t: "/sbin/iptables" if t == "iptables" else None):
            iptables.harden()
        flat = [" ".join(c) for c in calls]
        self.assertLess(next(i for i, c in enumerate(flat) if "-i lo" in c), next(i for i, c in enumerate(flat) if "-P INPUT DROP" in c))
        self.assertTrue(any("ESTABLISHED,RELATED" in c for c in flat))

    def test_ip6tables_deja_pasar_icmpv6_antes_del_drop(self):
        calls = []
        with mock.patch.object(core, "run", side_effect=lambda c, t=20: (calls.append(c) or (0, "-P INPUT ACCEPT\n" if c[1] == "-S" else ""))), mock.patch("shutil.which", return_value="/sbin/x"):
            iptables.harden()
        v6 = [" ".join(c) for c in calls if c[0] == "ip6tables"]
        corte = next(i for i, c in enumerate(v6) if "-P INPUT DROP" in c)
        self.assertLess(next(i for i, c in enumerate(v6) if "ipv6-icmp" in c), corte); self.assertLess(next(i for i, c in enumerate(v6) if "546" in c), corte)
        self.assertFalse(any("ipv6-icmp" in " ".join(c) for c in calls if c[0] == "iptables"))

    def test_si_falla_una_regla_previa_no_se_pone_drop(self):
        calls = []
        def run(c, t=20):
            calls.append(c); return (1, "no hay conntrack") if "conntrack" in c else (0, "-P INPUT ACCEPT\n" if c[1] == "-S" else "")
        with mock.patch.object(core, "run", side_effect=run), mock.patch("shutil.which", return_value="/sbin/x"):
            log = iptables.harden()
        self.assertFalse(any("DROP" in c for c in calls)); self.assertTrue(all("NO se pone DROP" in ln for ln in log))

    def _endurecer(self, falla_abrir):
        calls = []
        def run(cmd, timeout=20):
            calls.append(cmd)
            if falla_abrir and cmd[:2] == ["ufw", "allow"]:
                return 1, "ERROR: no se pudo"
            return 0, UFW if cmd[:3] == ["ufw", "status", "numbered"] else ""
        with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
             mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True), mock.patch.object(firewall, "ssh_ports", return_value={"ports": [], "sessions": []}):
            log = firewall.apply(core.load_config(), harden=True, state_dir=d, conf_dirs=[])
        return log, ["ufw", "default", "deny", "incoming"] in calls

    def test_no_se_deniega_por_defecto_si_un_puerto_no_se_pudo_abrir(self):
        log, denegado = self._endurecer(True)
        self.assertFalse(denegado); self.assertTrue(any("No se deniega por defecto" in ln and "443" in ln for ln in log))
        self.assertTrue(self._endurecer(False)[1])

    def test_la_copia_de_ufw_incluye_las_politicas_y_las_repone(self):
        self.assertIn("/etc/default/ufw", ufw.files())
        with tempfile.TemporaryDirectory() as d:
            origen, sistema = os.path.join(d, "copia"), os.path.join(d, "sistema"); os.makedirs(origen); os.makedirs(sistema)
            for nombre in ufw.DESTINOS:
                with open(os.path.join(origen, nombre), "w") as f:
                    f.write("antes " + nombre)
            destinos = {n: os.path.join(sistema, n) for n in ufw.DESTINOS}
            with mock.patch.dict(ufw.DESTINOS, destinos), mock.patch.object(core, "run", return_value=(0, "")):
                ufw.restore(origen)
            with open(destinos["ufw"]) as f:
                self.assertEqual(f.read(), "antes ufw")

    def test_configuracion(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.conf"); open(p, "w").write("[ban]\nbackend = auto\n\n[fim]\nwww = /x\n")
            firewall.set_config("allow_tcp", "80, 443,8080", p); firewall.set_config("allow_tcp", "80,443", p); firewall.set_config("keep_ssh", "no", p)
            cfg = core.load_config(p)
            self.assertEqual(firewall.settings(cfg)["allow_tcp"], [80, 443]); self.assertFalse(firewall.settings(cfg)["keep_ssh"]); self.assertEqual(cfg.get("fim", "www"), "/x")
            for k, v in (("allow_tcp", "80;rm"), ("allow_tcp", "70000"), ("backend", "x"), ("zzz", "1")):
                with self.assertRaises(ValueError):
                    firewall.set_config(k, v, p)

    SS = """tcp LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=1,fd=6))
tcp LISTEN 0 4096 0.0.0.0:9200 0.0.0.0:* users:(("java",pid=2,fd=6))
tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("docker-proxy",pid=3,fd=4))
tcp LISTEN 0 4096 127.0.0.1:3306 0.0.0.0:*
tcp LISTEN 0 4096 100.71.15.101%tailscale0:52047 0.0.0.0:*
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*
"""
    DOCKER = "web\t0.0.0.0:8080->80/tcp, :::8080->80/tcp\ndb\t33060/tcp, 127.0.0.1:3307->3306/tcp\napi\t0.0.0.0:9000->9000/tcp\n"

    def test_el_puerto_udp_de_tailscale_no_se_reporta_como_bloqueado(self):
        ss = 'udp UNCONN 0 0 0.0.0.0:41641 0.0.0.0:* users:(("tailscaled",pid=1,fd=3))\nudp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=2,fd=3))\n'
        r = {i["port"]: i for i in exposure.analyze(ss, set(), [])}
        self.assertEqual(r[41641]["status"], "privada"); self.assertIn("Tailscale", r[41641]["advice"]); self.assertEqual(r[5353]["status"], "bloqueado")

    def test_docker_publicado(self):
        d = exposure.parse_docker(self.DOCKER)
        self.assertEqual([(x["name"], x["port"], x["all"]) for x in d], [("web", 8080, True), ("web", 8080, True), ("db", 3307, False), ("api", 9000, True)])

    def test_exposicion_real(self):
        res = exposure.analyze(self.SS, {443}, exposure.parse_docker(self.DOCKER))
        st = {(r["proto"], r["port"]): r["status"] for r in res}
        self.assertEqual(st[("tcp", 8080)], "docker"); self.assertEqual(st[("tcp", 9000)], "docker")      # Docker salta el firewall (aunque no haya proceso que escuche)
        self.assertEqual(st[("tcp", 443)], "abierto"); self.assertEqual(st[("tcp", 9200)], "bloqueado")
        self.assertEqual(st[("tcp", 3306)], "local"); self.assertEqual(st[("tcp", 52047)], "privada"); self.assertEqual(st[("udp", 53)], "local")
        self.assertEqual(res[0]["status"], "docker")                                                        # lo más grave primero
        self.assertIn("127.0.0.1", next(r for r in res if r["port"] == 9200)["advice"])
        self.assertIn("web", next(r for r in res if r["port"] == 8080)["advice"])
        self.assertEqual(exposure.analyze(self.SS, {443}, exposure.parse_docker(self.DOCKER), True)[0]["status"] != "docker", True)   # con DROP en DOCKER-USER ya no se marca

    def _apply_prueba(self, d, run_rc=0):
        calls = []
        def run(cmd, timeout=20):
            calls.append(cmd); return (run_rc if cmd[0] == "systemd-run" else 0), UFW if cmd[:3] == ["ufw", "status", "numbered"] else ""
        f = os.path.join(d, "user.rules"); open(f, "w").write("x")
        env = {"SENTINEL_STATE": d}
        with mock.patch.dict(os.environ, env), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
             mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True), \
             mock.patch.object(firewall.shutil, "which", return_value="/usr/bin/x"), mock.patch.object(os.path, "isdir", return_value=True):
            log = firewall.apply(core.load_config(), state_dir=d, conf_dirs=[f], probar=60)
        return log, calls

    def test_aplicar_a_prueba_programa_la_reversion(self):
        with tempfile.TemporaryDirectory() as d:
            log, calls = self._apply_prueba(d)
            sr = next(c for c in calls if c[0] == "systemd-run")
            self.assertIn("--on-active", sr); self.assertIn("60s", sr); self.assertEqual(sr[-3:], ["firewall", "restaurar", "--pendiente"])
            with mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
                pend = firewall.pending()
            self.assertTrue(pend and pend["seconds"] == 60 and os.path.isdir(pend["copy"])); self.assertTrue(any("A PRUEBA" in l for l in log))

    def test_si_no_se_puede_programar_la_reversion_no_se_cambia_nada(self):
        with tempfile.TemporaryDirectory() as d:
            log, calls = self._apply_prueba(d, run_rc=1)
            self.assertEqual([c for c in calls if c[:2] in (["ufw", "allow"], ["ufw", "--force"])], [])
            self.assertTrue(any("No se aplicó nada" in l for l in log)); self.assertFalse(os.path.exists(os.path.join(d, "fw_pending.json")))

    def test_la_reversion_se_programa_antes_de_cambiar_nada(self):
        with tempfile.TemporaryDirectory() as d:
            _, calls = self._apply_prueba(d)
            primero = next(i for i, c in enumerate(calls) if c[:2] in (["ufw", "allow"], ["ufw", "--force"]))
            self.assertLess(next(i for i, c in enumerate(calls) if c[0] == "systemd-run"), primero)

    def test_con_una_prueba_sin_confirmar_no_se_aplica_otra(self):
        with tempfile.TemporaryDirectory() as d:
            self._apply_prueba(d)
            with mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
                copia = firewall.pending()["copy"]
            log, calls = self._apply_prueba(d)
            self.assertIn("sin confirmar", log[0]); self.assertEqual(calls, [])
            with mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
                self.assertEqual(firewall.pending()["copy"], copia)

    def test_el_monitor_revierte_una_prueba_que_nadie_revirtio(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            c = os.path.join(d, "firewall-copia-1"); os.makedirs(c)
            hechas, al = [], mock.Mock()
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=ufw), \
                 mock.patch.object(ufw, "restore", side_effect=lambda x: hechas.append(x) or ["ok"]), mock.patch.object(firewall, "save_snapshot", return_value={"ok": False}):
                core.atomic_write_json(firewall.pending_path(), {"copy": c, "deadline": core.now() + 50, "seconds": 60})
                firewall.watch(core.load_config(), al); self.assertEqual(hechas, [])                  # aún está a tiempo
                core.atomic_write_json(firewall.pending_path(), {"copy": c, "deadline": core.now() - 60, "seconds": 60})     # reinicio: el temporizador se perdió
                firewall.watch(core.load_config(), al)
            self.assertEqual(hechas, [c]); self.assertFalse(os.path.exists(firewall.pending_path())); self.assertEqual(al.emit.call_args[0][2], "prueba_revertida")

    def test_una_prueba_abandonada_por_una_version_anterior_no_pisa_las_reglas(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            c = os.path.join(d, "firewall-copia-1"); os.makedirs(c)
            al = mock.Mock()
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=ufw), \
                 mock.patch.object(ufw, "restore") as restaurar, mock.patch.object(firewall, "save_snapshot", return_value={"ok": False}):
                for accion in (lambda: firewall.watch(core.load_config(), al), lambda: firewall.restore(use_pending=True)):
                    core.atomic_write_json(firewall.pending_path(), {"copy": c, "deadline": core.now() - 86400, "seconds": 90})
                    accion()
                    self.assertFalse(os.path.exists(firewall.pending_path()))
            self.assertFalse(restaurar.called); self.assertEqual(al.emit.call_args[0][2], "prueba_antigua")

    def test_un_perfil_que_abre_un_puerto_restringido_se_sustituye(self):
        txt = "[ 1] OpenSSH                    ALLOW IN    Anywhere\n[ 2] 80,5432/tcp                ALLOW IN    Anywhere\n"
        reglas = ufw.parse_rules(txt); reglas[0].update(ports={22}, unknown=False)
        conf = dict(CONF, restrict=firewall.parse_restrict("22=100.64.0.0/10"))
        p = firewall.plan(reglas, conf, {"ports": [22], "sessions": []})
        self.assertEqual([r["id"] for r in p["remove"]], [1]); self.assertEqual([r["id"] for r in p["review"]], [2])
        self.assertTrue(any("sigue abierta a cualquiera" in ln for ln in firewall.describe(p, "ufw")))

    def test_si_no_se_abre_la_sustituta_la_regla_se_deja(self):
        txt = "[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 80/tcp                     ALLOW IN    Anywhere\n[ 3] 443/tcp                    ALLOW IN    Anywhere\n"
        calls = []
        def run(cmd, timeout=20):
            calls.append(cmd)
            if cmd[:2] == ["ufw", "allow"]:
                return 1, "ERROR"
            return 0, txt if cmd[:3] == ["ufw", "status", "numbered"] else ""
        cfg = core.load_config(); cfg.set("firewall", "restrict", "22=100.64.0.0/10")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run), \
             mock.patch.object(firewall, "pick", return_value=ufw), mock.patch.object(ufw, "outgoing_allowed", return_value=True), mock.patch.object(firewall, "ssh_ports", return_value={"ports": [22], "sessions": []}):
            log = firewall.apply(cfg, state_dir=d, conf_dirs=[], sin_prueba=True)
        self.assertFalse(any(c[:3] == ["ufw", "--force", "delete"] for c in calls)); self.assertTrue(any("se deja" in ln for ln in log))

    def test_restaurar_guarda_las_reglas_y_repone_los_bloqueos(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            c = os.path.join(d, "firewall-copia-1"); os.makedirs(c)
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=iptables), \
                 mock.patch.object(iptables, "restore", return_value=["ok"]), mock.patch.object(iptables, "save", return_value="reglas guardadas") as guardar, \
                 mock.patch.object(core.Banner, "resincronizar", return_value=["repuesto"]) as reponer:
                log = firewall.restore(c)
        self.assertTrue(guardar.called); reponer.assert_called_once_with("iptables"); self.assertEqual(log[-2:], ["reglas guardadas", "repuesto"])

    def test_la_reversion_programada_sin_pendiente_no_toca_nada(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            os.makedirs(os.path.join(d, "firewall-copia-1"))
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(ufw, "restore") as r:
                self.assertIn("No había", firewall.restore(use_pending=True)[0])
            self.assertFalse(r.called)

    def test_confirmar_cancela_la_reversion(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            core.atomic_write_json(firewall.pending_path(), {"copy": d, "deadline": core.now() + 50, "seconds": 60})
            calls = []
            with mock.patch.object(core, "run", side_effect=lambda c, t=20: calls.append(c) or (0, "")):
                self.assertIn("confirmados", firewall.confirm()[0])
            self.assertIn(["systemctl", "stop", "sentinel-fw-revert.timer"], calls); self.assertIsNone(firewall.pending())

    def test_confirmar_guarda_las_reglas_para_que_sobrevivan_al_reinicio(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            core.atomic_write_json(firewall.pending_path(), {"copy": d, "deadline": core.now() + 50, "seconds": 60})
            be = mock.Mock(NAME="iptables"); be.save.return_value = "reglas guardadas para que sigan tras reiniciar"
            with mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=be):
                log = firewall.confirm()
            be.save.assert_called_once_with()
            self.assertIn("reglas guardadas para que sigan tras reiniciar", log)
            with mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=be):
                firewall.confirm()                                              # sin nada pendiente no se guarda de nuevo
            be.save.assert_called_once_with()

    def test_restaurar_usa_la_copia_pendiente(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}):
            c = os.path.join(d, "firewall-copia-1"); os.makedirs(c)
            core.atomic_write_json(firewall.pending_path(), {"copy": c, "deadline": core.now() + 50, "seconds": 60})
            got = []
            with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", return_value=(0, "")), mock.patch.object(firewall, "pick", return_value=ufw), \
                 mock.patch.object(ufw, "restore", side_effect=lambda x: got.append(x) or ["ufw recargado"]):
                log = firewall.restore(use_pending=True)
            self.assertEqual(got, [c]); self.assertIsNone(firewall.pending())

    def test_puertos_por_origen(self):
        txt = UFW.replace("[ 8] 9200/tcp                   ALLOW IN    10.0.0.7", "[ 8] 9200/tcp                   ALLOW IN    10.0.0.0/8") + "[11] 22/tcp                     ALLOW IN    Anywhere\n"
        conf = dict(CONF, restrict=firewall.parse_restrict("22=100.64.0.0/10|203.0.113.7, 9200=10.0.0.0/8"))
        p = firewall.plan(ufw.parse_rules(txt), conf, {"ports": [], "sessions": []})
        self.assertIn(11, [r["id"] for r in p["remove"]])                       # 22 abierto a cualquiera sobra
        self.assertIn(8, [r["id"] for r in p["keep"]]); self.assertEqual(p["review"], [])      # 9200 desde 10.0.0.0/8 es lo pedido
        self.assertEqual(p["missing_from"], [(22, "100.64.0.0/10"), (22, "203.0.113.7/32")])
        self.assertNotIn(22, p["missing"]); self.assertTrue(any("solo desde 203.0.113.7/32" in l for l in firewall.describe(p, "ufw")))
        calls = []
        with mock.patch.object(core, "run", side_effect=lambda c, t=20: calls.append(c) or (0, "")):
            ufw.allow(22, "tcp", "100.64.0.0/10")
        self.assertEqual(calls[0], ["ufw", "allow", "from", "100.64.0.0/10", "to", "any", "port", "22", "proto", "tcp"])

    def test_perfiles_y_validacion(self):
        cfg = core.load_config(); cfg.set("firewall", "profile", "estacion")
        self.assertEqual(firewall.settings(cfg)["allow_tcp"], [])
        cfg.set("firewall", "profile", "web"); self.assertEqual(firewall.settings(cfg)["allow_tcp"], [80, 443])
        self.assertEqual(firewall.parse_restrict("22=bad|10.0.0.1, x=1, 80="), {22: ["10.0.0.1/32"]})
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.conf"); open(p, "w").write("[fim]\nwww = /x\n")
            firewall.set_config("restrict", "22=100.64.0.0/10|203.0.113.7", p); firewall.set_config("profile", "web", p); firewall.set_config("ssh_limit", "yes", p)
            self.assertEqual(firewall.settings(core.load_config(p))["restrict"], {22: ["100.64.0.0/10", "203.0.113.7/32"]})
            for k, v in (("restrict", "22=nada"), ("restrict", "22=10.0.0.1|zzz"), ("profile", "x"), ("ssh_limit", "tal vez")):
                with self.assertRaises(ValueError):
                    firewall.set_config(k, v, p)

    def test_ssh_con_limite_de_intentos(self):
        calls = []
        with mock.patch.object(core, "run", side_effect=lambda c, t=20: calls.append(c) or (0, "")):
            ufw.allow(22, "tcp", limit=True); ufw.allow(80, "tcp")
        self.assertEqual(calls, [["ufw", "limit", "22/tcp"], ["ufw", "allow", "80/tcp"]])

    def _snap(self, rules, docker=()):
        return {"ok": True, "rules": [{"label": l, "action": a, "from": f, "comment": "", "port": 0, "v6": False} for l, a, f in rules],
                "listening": [{"proto": "tcp", "port": p, "status": "docker"} for p in docker]}

    def test_aviso_si_cambian_el_firewall_por_fuera(self):
        emitted = []
        al = mock.Mock(); al.emit = lambda *a, **k: emitted.append(a)
        old = self._snap([("[ 1] 80/tcp", "ALLOW", "Anywhere")])
        new = self._snap([("[ 1] 80/tcp", "ALLOW", "Anywhere"), ("[ 2] 4444/tcp", "ALLOW", "Anywhere")], docker=[8080])
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"SENTINEL_STATE": d}), mock.patch.object(firewall, "save_snapshot", return_value=new):
            core.atomic_write_json(firewall.snapshot_path(), old)
            firewall.watch(core.load_config(), al)
            kinds = [(a[0], a[2]) for a in emitted]
            self.assertIn(("high", "regla_nueva"), kinds); self.assertIn(("high", "docker_expuesto"), kinds)
            emitted.clear(); firewall.mark_applied()
            core.atomic_write_json(firewall.snapshot_path(), old); firewall.watch(core.load_config(), al)
            self.assertEqual(emitted, [])                                        # lo cambió Sentinel: no se avisa

    def test_diff_ignora_la_numeracion(self):
        a = self._snap([("[ 1] 80/tcp", "ALLOW", "Anywhere"), ("[ 2] 443/tcp", "ALLOW", "Anywhere")])
        b = self._snap([("[ 1] 443/tcp", "ALLOW", "Anywhere"), ("[ 2] 80/tcp", "ALLOW", "Anywhere")])
        d = firewall.diff_snapshots(a, b); self.assertEqual((d["added"], d["removed"]), ([], []))


if __name__ == "__main__":
    unittest.main()
