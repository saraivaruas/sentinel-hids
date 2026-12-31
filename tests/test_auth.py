import json
import shutil
import subprocess
import time
import unittest
from unittest import mock

from helpers import Env
from sentinel import authwatch


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()
        self.a = authwatch.AuthWatch(self.e.cfg, self.e.alerter, self.e.allow, self.e.banner)

    def tearDown(self):
        self.e.close()

    def kinds(self):
        return [x["kind"] for x in self.e.events()]

    def test_fuerza_bruta_y_bloqueo(self):
        for i in range(5):
            self.a.handle("sshd", f"Failed password for invalid user admin from 203.0.113.9 port {4000 + i} ssh2", 1000 + i)
        self.assertIn("fuerza_bruta", self.kinds()); self.assertIn("simulado", self.kinds())   # backend none: solo simula

    def test_bajo_el_umbral_no_alerta(self):
        for i in range(4):
            self.a.handle("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2", 1000 + i)
        self.assertNotIn("fuerza_bruta", self.kinds())

    def test_ventana_de_tiempo(self):
        for i in range(5):
            self.a.handle("sshd", "Failed password for root from 203.0.113.9 port 22 ssh2", 1000 + i * 400)   # muy espaciados
        self.assertNotIn("fuerza_bruta", self.kinds())

    def test_red_local_no_se_bloquea(self):
        for i in range(8):
            self.a.handle("sshd", "Failed password for ana from 192.168.1.50 port 22 ssh2", 1000 + i)
        self.assertIn("fuerza_bruta", self.kinds()); self.assertIn("protegida", self.kinds()); self.assertNotIn("simulado", self.kinds())
        self.assertIn("no se bloqueó", [x["msg"] for x in self.e.events() if x["kind"] == "fuerza_bruta"][0])

    def test_acceso_tras_ataque_es_critico(self):
        for i in range(4):
            self.a.handle("sshd", "Failed password for ana from 203.0.113.9 port 22 ssh2", 1000 + i)
        self.a.handle("sshd", "Accepted password for ana from 203.0.113.9 port 22 ssh2", 1010)
        self.assertEqual([x["sev"] for x in self.e.events() if x["kind"] == "acceso_tras_ataque"], ["critical"])

    def test_root_remoto(self):
        self.a.handle("sshd", "Accepted publickey for root from 198.51.100.4 port 5555 ssh2", 5)
        self.assertIn("root_remoto", self.kinds())

    def test_escaneo_de_puertos_por_ufw(self):
        for p in range(1, 15):
            self.a.handle("kernel", f"[UFW BLOCK] IN=wlo1 OUT= MAC=aa SRC=198.51.100.77 DST=10.0.0.2 LEN=60 PROTO=TCP SPT=4444 DPT={p} WINDOW=64", 2000 + p * 0.5, kernel=True)
        self.assertIn("escaneo_de_puertos", self.kinds())

    def test_escaneo_lento_se_nota_aunque_quede_bajo_el_umbral_rapido(self):
        """Un puerto nuevo cada hora nunca llega a los 12 en 60 s del escaneo rápido, pero sí a los 20 en 24 h del escaneo lento."""
        base = 2000.0
        for p in range(1, 20):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=198.51.100.77 DST=10.0.0.2 PROTO=TCP DPT={p}", base + p * 3600, kernel=True)
        self.assertNotIn("escaneo_de_puertos", self.kinds())          # ninguno de los toques, por sí solo, cruza el umbral rápido
        self.assertNotIn("escaneo_lento", self.kinds())               # 19 puertos: todavía no llega a los 20
        self.a.handle("kernel", f"[UFW BLOCK] SRC=198.51.100.77 DST=10.0.0.2 PROTO=TCP DPT=20", base + 20 * 3600, kernel=True)
        ev = [x for x in self.e.events() if x["kind"] == "escaneo_lento"]
        self.assertEqual(len(ev), 1); self.assertIn("20 puertos", ev[0]["msg"]); self.assertNotIn("no se bloqueó", ev[0]["msg"])
        self.assertEqual(self.bloqueadas(), {"198.51.100.77"})

    def test_escaneo_lento_el_mismo_puerto_repetido_no_cuenta(self):
        for i in range(30):
            self.a.handle("kernel", "[UFW BLOCK] SRC=198.51.100.77 DST=10.0.0.2 PROTO=TCP DPT=443", 2000 + i * 3600, kernel=True)
        self.assertNotIn("escaneo_lento", self.kinds())

    def test_escaneo_lento_fuera_de_la_ventana_de_24h_no_se_acumula(self):
        """Si pasan más de 24 h entre dos puertos, el conteo vuelve a empezar: no es ya «el mismo escaneo»."""
        for p in range(1, 15):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=198.51.100.77 DST=10.0.0.2 PROTO=TCP DPT={p}", 2000 + p * 7200, kernel=True)      # 14 puertos en 28 h
        self.assertNotIn("escaneo_lento", self.kinds())                # los primeros ya vencieron cuando se tocó el último

    def test_escaneo_lento_desde_la_red_protegida_avisa_sin_bloquear(self):
        for p in range(1, 21):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=192.168.1.99 DST=192.168.1.2 PROTO=TCP DPT={p}", 2000 + p * 3600, kernel=True)
        ev = [x for x in self.e.events() if x["kind"] == "escaneo_lento"]
        self.assertEqual(len(ev), 1); self.assertIn("no se bloqueó", ev[0]["msg"])
        self.assertEqual(self.a.banner.bans, {})

    def test_escaneo_lento_se_puede_apagar(self):
        e = Env(extra="[auth]\nscan_ports_lento = 0\n")
        try:
            a = authwatch.AuthWatch(e.cfg, e.alerter, e.allow, e.banner)
            for p in range(1, 40):
                a.handle("kernel", f"[UFW BLOCK] SRC=198.51.100.77 DST=10.0.0.2 PROTO=TCP DPT={p}", 2000 + p * 3600, kernel=True)
            self.assertFalse([x for x in e.events() if x["kind"] == "escaneo_lento"])
        finally:
            e.close()

    def test_escaneo_local_avisa_igual_pero_no_bloquea(self):
        for p in range(1, 15):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=192.168.1.99 DST=192.168.1.2 PROTO=TCP DPT={p}", 2000 + p, kernel=True)
        ev = [x for x in self.e.events() if x["kind"] == "escaneo_de_puertos"]
        self.assertEqual([x["sev"] for x in ev], ["high"]); self.assertIn("no se bloqueó", ev[0]["msg"])
        self.assertIn("protegida", self.kinds()); self.assertNotIn("simulado", self.kinds())

    def test_escaneo_publico_sigue_bloqueando(self):
        for p in range(1, 15):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=198.51.100.77 DST=192.168.1.2 PROTO=TCP DPT={p}", 2000 + p, kernel=True)
        ev = [x for x in self.e.events() if x["kind"] == "escaneo_de_puertos"]
        self.assertNotIn("no se bloqueó", ev[0]["msg"]); self.assertIn("simulado", self.kinds()); self.assertNotIn("protegida", self.kinds())

    def test_difusion_de_la_red_local_no_es_un_escaneo(self):
        for p in range(1, 30):
            self.a.handle("kernel", f"[UFW BLOCK] SRC=192.168.1.99 DST=255.255.255.255 PROTO=UDP DPT={p}", 2000 + p, kernel=True)
            self.a.handle("kernel", f"[UFW BLOCK] SRC=192.168.1.98 DST=224.0.0.251 PROTO=UDP DPT={p}", 2000 + p, kernel=True)
        self.assertNotIn("escaneo_de_puertos", self.kinds())

    def test_difusion_a_la_subred_no_es_un_escaneo(self):
        """x.x.x.255 no se reconoce por la IP sin la máscara de la red, pero la MAC de destino es la de difusión."""
        for p in range(1, 30):
            self.a.handle("kernel", f"[UFW BLOCK] IN=eth0 OUT= MAC=ff:ff:ff:ff:ff:ff:aa:bb:cc:dd:ee:01:08:00 SRC=192.168.1.97 DST=192.168.1.255 PROTO=UDP SPT=5000 DPT={p}", 2000 + p, kernel=True)
            self.a.handle("kernel", f"[UFW BLOCK] IN=eth0 OUT= MAC=01:00:5e:7f:ff:fa:aa:bb:cc:dd:ee:02:08:00 SRC=192.168.1.96 DST=239.255.255.250 PROTO=UDP SPT=5000 DPT={p}", 2000 + p, kernel=True)
        self.assertNotIn("escaneo_de_puertos", self.kinds())

    def test_escaneo_dirigido_con_mac_propia_si_avisa(self):
        for p in range(1, 30):
            self.a.handle("kernel", f"[UFW BLOCK] IN=eth0 OUT= MAC=82:f3:c0:48:36:62:aa:bb:cc:dd:ee:01:08:00 SRC=192.168.1.97 DST=192.168.1.2 PROTO=TCP SPT=5000 DPT={p}", 2000 + p, kernel=True)
        self.assertIn("escaneo_de_puertos", self.kinds())

    def test_ingreso_correcto_desde_la_red_local_no_avisa(self):
        self.a.handle("sshd", "Accepted publickey for ana from 192.168.1.50 port 5555 ssh2", 5)
        self.a.handle("sshd", "Accepted password for root from 10.0.0.7 port 5555 ssh2", 6)
        self.a.handle("sshd", "Failed password for ana from 192.168.1.50 port 22 ssh2", 7)         # un descuido suelto
        self.assertEqual([k for k in self.kinds() if k not in ("protegida",)], [])

    def test_su_fallido_de_macos(self):
        self.a.handle("su", "BAD SU ana to root on /dev/ttys001", 1)
        ev = [x for x in self.e.events() if x["kind"] == "su_fallido"]
        self.assertEqual(len(ev), 1)
        self.assertIn("hacia root por ana", ev[0]["msg"])

    def linea_mac(self, msg, ruta="/usr/libexec/sshd-session", origen=None):
        return json.dumps({"processImagePath": ruta, "senderImagePath": origen or ruta, "eventMessage": msg}) + "\n"

    def test_registro_de_macos(self):
        fallo = "Failed password for invalid user noexiste from 203.0.113.9 port 49162 ssh2"
        self.assertEqual(authwatch.mensaje_mac(self.linea_mac(fallo)), ("sshd", fallo))
        self.assertIsNone(authwatch.mensaje_mac('Filtering the log data using "..."\n'))
        self.assertIsNone(authwatch.mensaje_mac('{"count":759,"finished":1}\n'))
        self.assertIsNone(authwatch.mensaje_mac("[1, 2]\n"))
        self.assertIsNone(authwatch.mensaje_mac(self.linea_mac(fallo, ruta="/tmp/sshd-session")))               # impostor
        self.assertIsNone(authwatch.mensaje_mac(self.linea_mac(fallo, origen="/usr/lib/pam/libpam.2.dylib")))    # biblioteca

    def entrada(self, i, cursor=None, t=None, ip="203.0.113.9"):
        r = {"MESSAGE": f"Failed password for root from {ip} port {4000 + i} ssh2", "_TRANSPORT": "syslog", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd", "_UID": "0",
             "__CURSOR": cursor or f"s=a;i={i}", "__REALTIME_TIMESTAMP": str(int((t if t is not None else 1_700_000_000 + i) * 1e6))}
        return json.dumps(r) + "\n"

    def seguir(self, lineas, rc=0):
        with mock.patch.object(authwatch.plataforma, "ES_MAC", False), mock.patch.object(authwatch.subprocess, "Popen") as popen:
            popen.return_value.stdout = iter(lineas)
            popen.return_value.wait.return_value = rc
            self.a.follow()
        return popen

    def test_journal_sin_cursor_sigue_desde_ahora_y_guarda_el_ultimo(self):
        popen = self.seguir([self.entrada(i) for i in range(3)])
        cmd = popen.call_args[0][0]
        self.assertIn("-n", cmd); self.assertNotIn("--after-cursor", " ".join(cmd))
        self.assertEqual(authwatch.leer_cursor(), "s=a;i=2")

    def test_journal_con_cursor_retoma_con_tope_y_usa_la_hora_de_cada_entrada(self):
        authwatch.guardar_cursor("s=a;i=7", time.time() - 60)
        # cinco fallos separados por horas: con la hora real no suman, con la hora actual sí
        popen = self.seguir([self.entrada(i, t=1_700_000_000 + i * 3600) for i in range(5)])
        cmd = popen.call_args[0][0]
        self.assertIn("--after-cursor=s=a;i=7", cmd)
        self.assertFalse(any(c.startswith("--since=") for c in cmd)); self.assertNotIn("-n", cmd)
        self.assertNotIn("fuerza_bruta", self.kinds())

    def test_journal_rechaza_el_cursor_y_se_vuelve_a_ahora_una_sola_vez(self):
        authwatch.guardar_cursor("s=a;i=7", time.time() - 60)
        llamadas = []
        def popen(cmd, **k):
            llamadas.append(cmd)
            return mock.Mock(stdout=iter([]), wait=mock.Mock(return_value=1 if len(llamadas) == 1 else 0))
        with mock.patch.object(authwatch.plataforma, "ES_MAC", False), mock.patch.object(authwatch.subprocess, "Popen", side_effect=popen):
            self.a.follow()
        self.assertEqual(len(llamadas), 2)
        self.assertIn("--after-cursor=s=a;i=7", llamadas[0]); self.assertIn("-n", llamadas[1])
        self.assertIsNone(authwatch.leer_cursor())

    def test_el_comando_nunca_junta_since_y_after_cursor(self):
        ahora = 1_700_000_000
        casos = {"reciente": {"cursor": "s=a;i=1", "t": ahora - 60}, "viejo": {"cursor": "s=a;i=1", "t": ahora - 10 * 3600}, "sin hora": {"cursor": "s=a;i=1", "t": None}, "nada": None}
        for nombre, estado in casos.items():
            cmd = authwatch.comando_journal(estado, ahora=ahora)
            usa = lambda x: any(c.startswith(x) for c in cmd)
            self.assertFalse(usa("--since") and usa("--after-cursor"), nombre)
            self.assertEqual((usa("--after-cursor"), usa("--since"), "-n" in cmd), {"reciente": (True, False, False), "viejo": (False, True, False), "sin hora": (False, True, False), "nada": (False, False, True)}[nombre])

    @unittest.skipUnless(shutil.which("journalctl"), "necesita journalctl")
    def test_journalctl_real_acepta_las_ordenes_armadas(self):
        try:
            r = subprocess.run(["journalctl", "-n", "1", "-o", "json"], capture_output=True, text=True, timeout=20)
            ent = json.loads(r.stdout.splitlines()[0]) if r.returncode == 0 and r.stdout.strip() else None
        except (OSError, ValueError, subprocess.TimeoutExpired):
            ent = None
        if not ent or "__CURSOR" not in ent:
            self.skipTest("no se puede leer el journal")
        t = authwatch.hora_entrada(ent) or time.time()
        for estado in ({"cursor": ent["__CURSOR"], "t": t}, {"cursor": ent["__CURSOR"], "t": None}, {"cursor": ent["__CURSOR"], "t": time.time() - 10 * 3600}):
            cmd = authwatch.comando_journal(estado, seguir=False)
            r = subprocess.run(cmd + ["-n", "5"], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.returncode, 0, f"{cmd}: {r.stderr}")

    def test_cursor_ilegible_o_con_forma_de_opcion_se_ignora(self):
        for malo in ({"cursor": "--vacuum-size=1"}, {"cursor": 5}, [1]):
            authwatch.core.atomic_write_json(authwatch.ruta_cursor(), malo)
            self.assertIsNone(authwatch.leer_cursor())

    def test_follow_en_macos_lee_el_registro_unificado(self):
        lineas = [self.linea_mac(f"Failed password for root from 203.0.113.9 port {4000 + i} ssh2") for i in range(5)]
        # el bloqueo que dispara esta prueba también consulta la puerta de enlace (route -n get default en Mac): con el mismo Popen simulado,
        # se mockea aparte para no confundir con la llamada a «log stream» que es lo que esta prueba quiere comprobar
        with mock.patch.object(authwatch.plataforma, "ES_MAC", True), mock.patch.object(authwatch.subprocess, "Popen") as popen, \
                mock.patch.object(authwatch.core, "puerta_de_enlace", return_value=""):
            popen.return_value.stdout = iter(lineas)
            self.a.follow()
        self.assertEqual(popen.call_args[0][0][:2], ["log", "stream"])
        popen.return_value.terminate.assert_called_once()
        self.assertIn("fuerza_bruta", self.kinds())

    def bloqueadas(self):
        return {x["data"].get("ip") for x in self.e.events() if x["kind"] in ("fuerza_bruta", "escaneo_de_puertos", "escaneo_lento")}

    def test_el_nombre_de_usuario_no_puede_elegir_la_ip(self):
        for usuario in ("a from 8.8.8.8", "a from 8.8.8.8 port 1 ssh2", "a from 8.8.8.8 port 1 ssh2: RSA SHA256:x"):
            for i in range(5):
                self.a.handle("sshd", f"Failed password for invalid user {usuario} from 203.0.113.9 port {4000 + i} ssh2", 100 + i)
                self.a.handle("sshd", f"Invalid user {usuario} from 203.0.113.9 port {4000 + i}", 100 + i)
        self.assertEqual(self.bloqueadas(), {"203.0.113.9"})

    def test_el_nombre_de_usuario_no_finge_el_cortafuegos_ni_un_ingreso(self):
        for p in range(1, 15):
            self.a.handle("sshd", f"Invalid user [UFW BLOCK] SRC=8.8.8.8 PROTO=TCP DPT={p} from 203.0.113.9 port 4000", 100 + p)
        self.a.handle("sshd", "Invalid user Accepted password for root from 4.4.4.4 port 1 ssh2 from 203.0.113.9 port 4001", 120)
        self.assertEqual(self.bloqueadas(), {"203.0.113.9"})
        self.assertNotIn("root_remoto", self.kinds()); self.assertNotIn("escaneo_de_puertos", self.kinds())

    def test_texto_de_ssh_o_ufw_de_otro_programa_no_cuenta(self):
        for i in range(15):
            self.a.handle("sentinel", "Failed password for root from 8.8.8.8 port 1 ssh2", 100 + i)
            self.a.handle("sentinel", f"[UFW BLOCK] SRC=8.8.8.8 PROTO=TCP DPT={i + 1}", 100 + i)
        self.assertEqual(self.kinds(), [])

    def test_certificado_con_texto_ambiguo_no_bloquea_a_nadie(self):
        msg = "Failed publickey for ana from 203.0.113.9 port 5 ssh2: ED25519-CERT SHA256:a ID x from 8.8.8.8 port 1 ssh2: A b ID y (serial 0) CA ED25519 SHA256:c"
        for i in range(6):
            self.a.handle("sshd", msg, 100 + i)
        self.assertEqual(self.kinds(), [])

    def test_origen_de_cada_entrada(self):
        r = lambda **k: authwatch.origen({"_TRANSPORT": "syslog", **k})
        self.assertEqual(r(_COMM="sshd", _UID="0", SYSLOG_IDENTIFIER="sshd"), "sshd")
        self.assertEqual(r(_COMM="sshd-session", _UID="0"), "sshd")
        self.assertEqual(r(_UID="0", SYSLOG_IDENTIFIER="sshd"), "sshd")                              # el proceso ya había terminado
        self.assertEqual(r(_COMM="logger", _UID="1000", SYSLOG_IDENTIFIER="sshd"), "")               # logger -t sshd
        self.assertEqual(r(_COMM="logger", _UID="0", SYSLOG_IDENTIFIER="sshd"), "")
        self.assertEqual(r(_COMM="sshd", _UID="1000", SYSLOG_IDENTIFIER="sshd"), "")                 # un programa propio llamado sshd
        self.assertEqual(r(_UID="1000", SYSLOG_IDENTIFIER="sshd"), "")
        self.assertEqual(r(_COMM="logger", _UID="1000", SYSLOG_IDENTIFIER="kernel"), "")             # logger -p kern.info
        self.assertEqual(authwatch.origen({"_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "kernel"}), "kernel")
        self.assertEqual(r(_COMM="sudo", _UID="1000", _EXE="/usr/bin/sudo"), "sudo")
        self.assertEqual(r(_COMM="sudo", _UID="1000", _EXE="/tmp/sudo"), "")

    def test_en_linux_solo_se_atiende_a_quien_puede_escribir_cada_cosa(self):
        def linea(msg, **k):
            return json.dumps({"MESSAGE": msg, "_TRANSPORT": "syslog", "SYSLOG_IDENTIFIER": "sshd", **k}) + "\n"

        falsas = [linea(f"Failed password for root from 8.8.8.8 port {i} ssh2", _COMM="logger", _UID="1000") for i in range(8)]
        reales = [linea(f"Failed password for root from 203.0.113.9 port {i} ssh2", _COMM="sshd", _UID="0") for i in range(5)]
        with mock.patch.object(authwatch.plataforma, "ES_MAC", False), mock.patch.object(authwatch.subprocess, "Popen") as popen:
            popen.return_value.stdout = iter(falsas + reales)
            self.a.follow()
        self.assertIn("_UID", popen.call_args[0][0][-1])
        self.assertEqual(self.bloqueadas(), {"203.0.113.9"})

    def test_sudo_fallido(self):
        self.a.handle("sudo", "ana : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/ana ; USER=root ; COMMAND=/bin/ls", 1)
        self.assertIn("sudo_fallido", self.kinds())
