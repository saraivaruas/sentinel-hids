import http.client
import io
import json
import os
import socket
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

from helpers import Env, core
from sentinel import ui


class UiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = Env()
        os.environ["XDG_CONFIG_HOME"] = os.path.join(cls.e.dir, "cfg")
        cls.token = ui.load_token()
        cls.e.alerter.emit("high", "auth", "fuerza_bruta", "<script>alert(1)</script> desde 203.0.113.9", key="x", ip="203.0.113.9")
        cls.srv = ui.Server(0, cls.token, ui.Data(cls.e.cfg))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); cls.e.close()

    def req(self, method, path, headers=None, body=None, cookie=True, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": host or f"127.0.0.1:{self.port}"}
        if cookie:
            h["Cookie"] = f"sentinel_t={self.srv.sesion}"
        h.update(headers or {})
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        return r.status, dict(r.getheaders()), data

    def test_sin_llave_no_entra(self):
        self.assertEqual(self.req("GET", "/", cookie=False)[0], 403)
        self.assertEqual(self.req("GET", "/api/overview", cookie=False)[0], 403)
        self.assertEqual(self.req("GET", "/api/overview", headers={"Cookie": "sentinel_t=incorrecta"}, cookie=False)[0], 403)

    def test_llave_en_la_url_pone_cookie_y_redirige(self):
        st, h, _ = self.req("GET", f"/?t={self.token}", cookie=False)
        self.assertEqual(st, 302); self.assertIn("HttpOnly", h["Set-Cookie"]); self.assertIn("SameSite=Strict", h["Set-Cookie"])
        self.assertEqual(self.req("GET", "/?t=mala", cookie=False)[0], 403)

    def test_el_navegador_recibe_un_permiso_de_un_solo_uso_y_no_la_llave(self):
        url = ui.enlace(self.port, self.token)
        self.assertNotIn(self.token, url)
        ruta = url[url.index("/?b="):]
        st, h, _ = self.req("GET", ruta, cookie=False)
        self.assertEqual(st, 302); self.assertNotIn(self.token, h["Set-Cookie"]); self.assertIn(self.srv.sesion, h["Set-Cookie"])
        self.assertEqual(self.req("GET", ruta, cookie=False)[0], 403)                              # ya se usó
        self.assertEqual(self.req("GET", "/api/overview", headers={"Cookie": f"sentinel_t={self.token}"}, cookie=False)[0], 403)

    def test_un_permiso_caducado_alterado_o_de_otro_puerto_no_vale(self):
        with mock.patch.object(ui.time, "time", return_value=time.time() - 3600):
            viejo = ui.enlace(self.port, self.token)
        otro_puerto, otra_llave = ui.enlace(self.port + 1, self.token), ui.enlace(self.port, "x" * 43)
        bueno = ui.enlace(self.port, self.token)
        alterado = bueno[:-1] + ("0" if bueno[-1] != "0" else "1")
        for url in (viejo, otro_puerto, otra_llave, alterado):
            self.assertEqual(self.req("GET", url[url.index("/?b="):], cookie=False)[0], 403, url)

    def test_otro_panel_no_acepta_la_cookie_de_este(self):
        otro = ui.Server(0, self.token, self.srv.data); self.addCleanup(otro.server_close)
        self.assertNotEqual(otro.sesion, self.srv.sesion)

    def test_solo_se_abre_el_navegador_si_el_puerto_es_del_panel_propio(self):
        self.assertTrue(ui.es_mi_panel(self.port, self.token))
        self.assertFalse(ui.es_mi_panel(self.port, "otra-llave-" * 4))
        ajeno = socket.socket(); ajeno.bind(("127.0.0.1", 0)); ajeno.listen(); self.addCleanup(ajeno.close)
        recibido = []
        def responder():
            c, _ = ajeno.accept()
            recibido.append(c.recv(4000)); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nsi"); c.close()
        h = threading.Thread(target=responder, daemon=True); h.start()
        with mock.patch.object(ui, "open_window") as abrir, redirect_stdout(io.StringIO()) as salida:
            self.assertEqual(ui.run_ui(ajeno.getsockname()[1], True, self.e.cfg), 1)
        h.join(5)
        self.assertFalse(abrir.called); self.assertIn("no es tu panel", salida.getvalue()); self.assertNotIn(self.token.encode(), recibido[0])

    def test_host_falso_es_rechazado(self):
        """Anti DNS-rebinding: una página externa que apunta a 127.0.0.1 trae otro Host."""
        self.assertEqual(self.req("GET", "/api/overview", host="atacante.example:80")[0], 403)
        self.assertEqual(self.req("GET", "/api/overview", host=f"localhost:{self.port}")[0], 200)

    def test_cabeceras_de_seguridad(self):
        st, h, body = self.req("GET", "/")
        self.assertEqual(st, 200); self.assertIn(b"Sentinel", body)
        self.assertIn("default-src 'self'", h["Content-Security-Policy"]); self.assertEqual(h["X-Frame-Options"], "DENY"); self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertNotIn(b"<script>", body.replace(b'<script src="/static/app.js">', b""))     # sin scripts en línea

    def test_resumen_trae_datos_y_el_texto_hostil_viaja_como_dato(self):
        st, h, body = self.req("GET", "/api/overview")
        d = json.loads(body)
        for k in ("level", "counts24", "hours", "events", "bans", "services", "top_ips"):
            self.assertIn(k, d)
        self.assertEqual(len(d["hours"]), 24)
        self.assertTrue(any("<script>" in e["msg"] for e in d["events"]))       # llega intacto como JSON; el panel lo muestra con textContent
        self.assertEqual(h["Content-Type"], "application/json; charset=utf-8")
        js = self.req("GET", "/static/app.js")[2].decode()
        self.assertNotIn("innerHTML", js)        # el panel nunca arma HTML con datos

    def test_filtro_de_eventos(self):
        _, _, b = self.req("GET", "/api/events?min=critical&hours=24")
        self.assertEqual(json.loads(b), [])
        _, _, b = self.req("GET", "/api/events?q=203.0.113.9")
        self.assertEqual(len(json.loads(b)), 1)

    def test_post_exige_json_y_mismo_origen(self):
        body = json.dumps({"name": "scan"})
        self.assertEqual(self.req("POST", "/api/action", {"Content-Type": "text/plain"}, body)[0], 403)
        self.assertEqual(self.req("POST", "/api/action", {"Content-Type": "application/json", "Origin": "http://evil.example"}, body)[0], 403)
        self.assertEqual(self.req("POST", "/api/action", {"Content-Type": "application/json"}, body, cookie=False)[0], 403)

    def test_acciones_invalidas_se_rechazan(self):
        for b in ({"name": "rm -rf"}, {"name": "unban", "ip": "no-es-ip; reboot"}, {"name": "baseline_accept", "paths": ["/etc; reboot"]}, {"name": "baseline_accept", "paths": ["relativa"]},
                  {"name": "allow", "tipo": "port", "valor": "99999"}, {"name": "allow", "tipo": "proc", "valor": "a b;c"}, {"name": "allow", "tipo": "ip", "valor": "x"}):
            st, _, body = self.req("POST", "/api/action", {"Content-Type": "application/json"}, json.dumps(b))
            r = json.loads(body)
            self.assertFalse(r["ok"], b); self.assertIn("rechazada", r["out"], b)

    def test_traversal_de_rutas(self):
        for p in ("/static/..%2f..%2fetc%2fpasswd", "/static/../core.py", "/static/app.js/../../core.py", "/static/noexiste.js"):
            self.assertEqual(self.req("GET", p)[0], 404, p)

    def test_argumentos_de_acciones_validas(self):
        self.assertEqual(ui.build_action({"name": "unban", "ip": "203.0.113.9"}), ["bans", "unban", "203.0.113.9"])
        self.assertEqual(ui.build_action({"name": "allow", "tipo": "ip", "valor": "203.0.113.0/24"}), ["allow", "ip", "203.0.113.0/24"])
        self.assertEqual(ui.build_action({"name": "scan_deep"}), ["scan", "--deep", "--quiet"])

    def test_el_panel_se_reinicia_si_cambia_la_version_instalada(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "core.py"); open(f, "w").write('VERSION = "9.9.9"\n')
            self.assertEqual(ui.installed_version(f), "9.9.9"); self.assertIsNone(ui.installed_version(os.path.join(d, "no.py")))
            srv = mock.Mock(); ui.watch_updates(srv, every=0.05, core_file=f)
            for _ in range(40):
                if srv.schedule_restart.called:
                    break
                time.sleep(0.05)
            self.assertTrue(srv.schedule_restart.called)                       # el disco tiene otra versión que la que corre
            same = mock.Mock(); open(f, "w").write(f'VERSION = "{core.VERSION}"\n'); ui.watch_updates(same, every=0.05, core_file=f); time.sleep(0.3)
            self.assertFalse(same.schedule_restart.called)

    def test_acciones_del_firewall(self):
        self.assertEqual(ui.build_action({"name": "fw_estado"}), ["firewall", "estado", "--guardar"])
        self.assertEqual(ui.build_action({"name": "fw_aplicar"}), ["firewall", "aplicar", "--probar", "90"])
        self.assertEqual(ui.build_action({"name": "fw_aplicar", "endurecer": True}), ["firewall", "aplicar", "--probar", "90", "--endurecer"])
        self.assertEqual(ui.build_action({"name": "fw_aplicar", "endurecer": "--rm"}), ["firewall", "aplicar", "--probar", "90"])
        self.assertEqual(ui.build_action({"name": "fw_confirmar"}), ["firewall", "confirmar"]); self.assertEqual(ui.build_action({"name": "fw_revertir"}), ["firewall", "restaurar", "--pendiente"])
        self.assertEqual(ui.build_action({"name": "fw_config", "clave": "allow_tcp", "valor": "80,443"}), ["firewall", "config", "allow_tcp", "80,443"])
        for b in ({"name": "fw_config", "clave": "x", "valor": "1"}, {"name": "fw_config", "clave": "allow_tcp", "valor": "80;reboot"}, {"name": "fw_config", "clave": "backend", "valor": "$(id)"}):
            self.assertFalse(self.req("POST", "/api/action", {"Content-Type": "application/json"}, json.dumps(b))[0] == 200 and json.loads(self.req("POST", "/api/action", {"Content-Type": "application/json"}, json.dumps(b))[2])["ok"], b)

    def test_api_firewall_lee_la_foto(self):
        code, _, data = self.req("GET", "/api/firewall")
        self.assertEqual(code, 200); self.assertFalse(json.loads(data)["ok"])          # sin foto todavía
        core.atomic_write_json(os.path.join(core.state_dir(), "firewall.json"), {"ok": True, "backend": "ufw", "plan": {}}, 0o640)
        self.assertEqual(json.loads(self.req("GET", "/api/firewall")[2])["backend"], "ufw")
        self.assertEqual(self.req("GET", "/api/firewall", cookie=False)[0], 403)

    def test_ajustes_validados(self):
        self.assertEqual(ui.build_action({"name": "ajustes", "pares": {"general.notify_min": "high", "general.notify_seconds": "10"}}), ["config", "general.notify_min=high", "general.notify_seconds=10"])
        self.assertEqual(ui.build_action({"name": "senuelos", "on": True}), ["senuelos", "activar"]); self.assertEqual(ui.build_action({"name": "senuelos", "on": "si"}), ["senuelos", "desactivar"])
        for malo in ({"general.notify_min": "ultra"}, {"general.email_to": "x@y"}, {"ban.ttl_seconds": "1"}, {"general.notify_seconds": "9999"}, {}, "texto"):
            with self.assertRaises((ValueError, TypeError)):
                ui.build_action({"name": "ajustes", "pares": malo})

    def test_api_ajustes(self):
        code, _, data = self.req("GET", "/api/settings")
        r = json.loads(data); self.assertEqual(code, 200)
        self.assertIn("general.notify_min", r["values"]); self.assertIn("active", r["honeypot"]); self.assertEqual(self.req("GET", "/api/settings", cookie=False)[0], 403)

    def test_ajustes_del_firewall_en_una_sola_autorizacion(self):
        self.assertEqual(ui.build_action({"name": "fw_config_varios", "pares": {"allow_tcp": "80,443", "profile": "web"}}), ["firewall", "config", "--pares", "allow_tcp=80,443", "profile=web"])
        for malo in ({"zzz": "1"}, {"allow_tcp": "80;rm"}, {}, "x"):
            with self.assertRaises((ValueError, TypeError)):
                ui.build_action({"name": "fw_config_varios", "pares": malo})

    def test_resumen_trae_datos_para_los_graficos(self):
        o = json.loads(self.req("GET", "/api/overview")[2])
        self.assertEqual(len(o["days"]), 7); self.assertEqual(set(o["days"][0]["c"]), set(core.SEV)); self.assertIsInstance(o["modules"], list)

    def test_acciones_del_pin(self):
        self.assertEqual(ui.build_action({"name": "pin_establecer", "pin": "", "nuevo": "secreto-1"}), ["pin", "establecer"])
        self.assertEqual(ui.build_action({"name": "pin_quitar"}), ["pin", "quitar"])
        for malo in ({"name": "pin_establecer", "nuevo": "corto"}, {"name": "pin_establecer", "nuevo": "secreto-1\n--x"}, {"name": "pin_establecer", "pin": "a\nb", "nuevo": "secreto-1"}):
            with self.assertRaises(ValueError):
                ui.build_action(malo)

    def test_el_pin_viaja_por_stdin_y_no_en_los_argumentos(self):
        seen = {}
        def fake(cmd, **k):
            seen["cmd"], seen["input"] = cmd, k.get("input")
            return mock.Mock(returncode=0, stdout="ok", stderr="")
        with mock.patch.object(ui, "sentinel_bin", return_value="/usr/bin/sentinel"), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(ui.subprocess, "run", side_effect=fake):
            ui.run_action({"name": "ajustes", "pares": {"general.notify_min": "high"}, "pin": "secreto-1"})
        self.assertIn("--pin-stdin", seen["cmd"]); self.assertNotIn("secreto-1", " ".join(seen["cmd"])); self.assertTrue(seen["input"].startswith("secreto-1\n"))

    def test_la_llave_es_privada(self):
        import stat
        self.assertEqual(stat.S_IMODE(os.stat(ui.token_path()).st_mode), 0o600); self.assertGreaterEqual(len(self.token), 40)


class ExcepcionesPanelTests(unittest.TestCase):
    def test_acciones_nuevas_con_valores_validados(self):
        from sentinel import ui
        self.assertEqual(ui.build_action({"name": "trabajo_iniciar", "horas": "2"}), ["trabajo", "iniciar", "--horas", "2"])
        self.assertEqual(ui.build_action({"name": "historial_borrar"}), ["historial", "borrar", "--si"])
        self.assertEqual(ui.build_action({"name": "excepcion_claude"}), ["excepciones", "claude"])
        for mala in ({"name": "trabajo_iniciar", "horas": "99"}, {"name": "ajustes", "pares": {"excepciones.carpetas_trabajo": "/etc"}},
                     {"name": "ajustes", "pares": {"excepciones.carpetas_programas": "/tmp/*"}}, {"name": "ajustes", "pares": {"update.repo": "otro/repo"}}):
            with self.assertRaises(ValueError):
                ui.build_action(mala)
        self.assertEqual(ui.build_action({"name": "ajustes", "pares": {"update.auto": "no"}}), ["config", "update.auto=no"])


if __name__ == "__main__":
    unittest.main()
