import argparse
import os
import plistlib
import tempfile
import unittest
from unittest import mock

import helpers  # noqa: F401  (pone el proyecto en sys.path)
from sentinel import cli, core, equipo, plataforma, servicio


class ServicioTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.d = d.name
        p = mock.patch.dict(os.environ, {"SENTINEL_LAUNCHD_DIR": self.d}); p.start(); self.addCleanup(p.stop)
        self.cargadas, self.calls = set(), []

    def mac(self, es=True):
        return mock.patch.object(plataforma, "ES_MAC", es)

    def launchctl(self, c, t=20):
        self.calls.append(c)
        nombre = c[-1].rsplit(".", 1)[-1] if c[1] != "bootstrap" else c[-1].rsplit(".", 2)[-2]
        if c[1] == "print":
            return (0, "\tstate = running\n") if nombre in self.cargadas else (113, "Could not find service")
        if c[1] == "bootstrap":
            self.cargadas.add(nombre)
        if c[1] == "bootout":
            self.cargadas.discard(nombre)
        return 0, ""

    def test_el_monitor_arranca_solo_y_se_reinicia(self):
        p = servicio.escribir("monitor", "/usr/bin/python3")
        with open(p, "rb") as f:
            d = plistlib.load(f)
        self.assertTrue(d["RunAtLoad"] and d["KeepAlive"])
        self.assertEqual(d["Label"], "io.github.saraivaruas.sentinel.monitor")
        self.assertEqual(d["ProgramArguments"][:2], ["/usr/bin/python3", "-I"]); self.assertEqual(d["ProgramArguments"][-2:], ["/opt/sentinel", "monitor"])
        self.assertNotIn("/opt/homebrew", d["EnvironmentVariables"]["PATH"])       # root no ejecuta programas que un usuario pueda cambiar
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o644)

    def test_horarios_de_las_tareas(self):
        self.assertEqual(servicio.definicion("scan", "py")["StartInterval"], 1800)
        self.assertEqual(servicio.definicion("equipo", "py", horas=["07:30", "22:05"])["StartCalendarInterval"], [{"Hour": 7, "Minute": 30}, {"Hour": 22, "Minute": 5}])
        self.assertEqual(servicio.definicion("report", "py")["StartCalendarInterval"]["Weekday"], 1)

    def test_iniciar_estado_y_detener_en_macos(self):
        for n in servicio.TAREAS:
            servicio.escribir(n, "/usr/bin/python3")
        with self.mac():
            self.assertEqual(servicio.estado("sentinel-monitor", self.launchctl), "inactive")
            self.assertEqual(servicio.iniciar(self.launchctl), [])
            self.assertEqual(self.cargadas, set(servicio.TAREAS))
            self.assertEqual(servicio.estado("sentinel-monitor", self.launchctl), "active")
            self.assertEqual(servicio.estado("sentinel-scan.timer", self.launchctl), "active")
            self.assertEqual(servicio.estado("crowdsec", self.launchctl), "not-found")
            self.assertEqual(servicio.detener(self.launchctl), []); self.assertEqual(self.cargadas, set())

    def test_avisa_si_falta_instalar(self):
        with self.mac():
            self.assertEqual(len(servicio.iniciar(self.launchctl)), 4)
            self.assertEqual(servicio.estado("sentinel-monitor", self.launchctl), "not-found")

    def test_detener_e_iniciar_desde_la_linea_de_comandos(self):
        e = helpers.Env(); self.addCleanup(e.close)
        for n in servicio.TAREAS:
            servicio.escribir(n, "/usr/bin/python3")
        self.cargadas.update(servicio.TAREAS)
        with self.mac(), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=self.launchctl), \
             mock.patch.object(cli.pin, "authorize_stop"), mock.patch.object(cli.pin, "revoke_stop"), mock.patch("builtins.print"):
            self.assertEqual(cli.cmd_detener(None), 0); self.assertEqual(self.cargadas, set())
            self.assertEqual(cli.cmd_iniciar(None), 0); self.assertEqual(self.cargadas, set(servicio.TAREAS))
        self.assertFalse([c for c in self.calls if c[0] == "systemctl"])

    def test_cambiar_el_horario_del_informe_en_macos(self):
        e = helpers.Env(); self.addCleanup(e.close)
        servicio.escribir("equipo", "/usr/bin/python3"); self.cargadas.add("equipo")
        with self.mac():
            ok, msg = equipo.aplicar_horario("07:30,19:00", self.launchctl)
        self.assertTrue(ok, msg)
        with open(servicio.ruta("equipo"), "rb") as f:
            self.assertEqual(plistlib.load(f)["StartCalendarInterval"], [{"Hour": 7, "Minute": 30}, {"Hour": 19, "Minute": 0}])
        self.assertIn("equipo", self.cargadas)
        self.assertFalse([c for c in self.calls if c[0] == "systemctl"])

    def test_detener_espera_a_que_launchd_termine(self):
        quedan = {"n": 3}                       # tras «bootout» la tarea sigue visible unas consultas más

        def lento(c, t=20):
            if c[1] == "bootout":
                return 36, "Operation now in progress"
            if not any(x[1] == "bootout" for x in self.calls):
                self.calls.append(c); return 0, ""
            quedan["n"] -= 1
            return (0 if quedan["n"] > 0 else 113), ""

        def run(c, t=20):
            r = lento(c, t)
            if c[1] == "bootout":
                self.calls.append(c)
            return r
        self.assertEqual(servicio.detener(run, ["monitor"], dormir=lambda s: None), [])
        self.assertEqual(quedan["n"], 0)

    def test_detener_avisa_si_no_termina(self):
        errores = servicio.detener(lambda c, t=20: (0, ""), ["monitor"], espera=0, dormir=lambda s: None)
        self.assertEqual(len(errores), 1); self.assertIn("monitor", errores[0])

    def test_senuelos_con_usuario_sin_privilegios_y_su_propia_configuracion(self):
        e = helpers.Env(extra="[honeypot]\nports = 2222,3390\n"); self.addCleanup(e.close)
        for n in servicio.TAREAS:
            servicio.escribir(n, "/usr/bin/python3")
        with self.mac():
            self.assertEqual(servicio.activar_senuelos("/usr/bin/python3", run=self.launchctl), [])
            with open(servicio.ruta("honeypot"), "rb") as f:
                d = plistlib.load(f)
            self.assertEqual((d["UserName"], d["GroupName"]), ("_sentinel", "_sentinel")); self.assertEqual(d["ProgramArguments"][-1], "honeypot")
            conf = d["EnvironmentVariables"]["SENTINEL_CONF"]
            self.assertEqual(os.stat(conf).st_mode & 0o777, 0o644)
            self.assertEqual(core.load_config(conf).get("honeypot", "ports"), "2222,3390")
            with open(conf, encoding="utf-8") as f:
                self.assertNotIn("[smtp]", f.read())
            self.assertEqual(servicio.estado("sentinel-honeypot", self.launchctl), "active")
            servicio.detener(self.launchctl); self.assertEqual(self.cargadas, set())
            servicio.iniciar(self.launchctl); self.assertIn("honeypot", self.cargadas)       # sigue activado tras detener e iniciar
            self.assertEqual(servicio.desactivar_senuelos(self.launchctl), [])
            self.assertFalse(os.path.exists(servicio.ruta("honeypot"))); self.assertEqual(servicio.estado("sentinel-honeypot", self.launchctl), "not-found")

    def _conf(self, honeypot: str):
        e = helpers.Env(extra="[honeypot]\n" + honeypot); self.addCleanup(e.close)
        os.environ["SENTINEL_CONF"] = os.path.join(e.dir, "sentinel.conf")
        return e

    def test_la_copia_de_los_senuelos_valida_cada_clave(self):
        self._conf("ports = 2222, 2222,abc,0,70000,3390,-5,2323\nbind = no-es-ip\nmax_conn_per_ip = 0\nread_timeout = 301\n")
        avisos = servicio.escribir_conf_senuelos()
        c = core.load_config(servicio.conf_senuelos())
        self.assertEqual(c.get("honeypot", "ports"), "2222,3390,2323")           # sin repetir y en el orden dado
        self.assertEqual((c.get("honeypot", "bind"), c.get("honeypot", "max_conn_per_ip"), c.get("honeypot", "read_timeout")), ("0.0.0.0", "20", "5"))
        texto = "\n".join(avisos)
        for esperado in ("«abc»", "«0»", "«70000»", "«-5»", "repetido", "«no-es-ip»", "max_conn_per_ip", "read_timeout"):
            self.assertIn(esperado, texto)
        self.assertEqual(len(avisos), 8)

    def test_la_copia_de_los_senuelos_acepta_valores_buenos_sin_avisos(self):
        self._conf("ports = 65535,1\nbind = 127.0.0.1\nmax_conn_per_ip = 1000\nread_timeout = 300\n")
        self.assertEqual(servicio.escribir_conf_senuelos(), [])
        c = core.load_config(servicio.conf_senuelos())
        self.assertEqual([c.get("honeypot", k) for k in ("ports", "bind", "max_conn_per_ip", "read_timeout")], ["65535,1", "127.0.0.1", "1000", "300"])
        self._conf("bind = ::1\n")
        self.assertEqual(servicio.escribir_conf_senuelos(), []); self.assertEqual(core.load_config(servicio.conf_senuelos()).get("honeypot", "bind"), "::1")

    def test_sin_ningun_puerto_valido_se_usan_los_de_fabrica_y_se_avisa(self):
        self._conf("ports = x,99999\n")
        avisos = servicio.escribir_conf_senuelos()
        self.assertEqual(core.load_config(servicio.conf_senuelos()).get("honeypot", "ports"), core.load_config(os.devnull).get("honeypot", "ports"))
        self.assertTrue(any("ningún puerto válido" in a for a in avisos))

    def test_la_copia_de_los_senuelos_es_644_atomica_y_solo_lleva_honeypot(self):
        e = self._conf("ports = 2222\n"); self.addCleanup(os.umask, os.umask(0o077))
        servicio.escribir_conf_senuelos()
        self.assertEqual(os.stat(servicio.conf_senuelos()).st_mode & 0o777, 0o644)
        self.assertEqual([n for n in os.listdir(e.dir) if n.endswith(".tmp") or n.startswith(".senuelos")], [])
        with open(servicio.conf_senuelos(), encoding="utf-8") as f:
            t = f.read()
        self.assertTrue(t.startswith("# Copia de [honeypot]")); self.assertIn("edita sentinel.conf", t)
        self.assertEqual([ln for ln in t.splitlines() if ln.startswith("[")], ["[honeypot]"])

    def test_si_falla_la_escritura_no_queda_el_temporal(self):
        e = self._conf("ports = 2222\n")
        with mock.patch.object(os, "replace", side_effect=OSError("disco lleno")), self.assertRaises(OSError):
            servicio.escribir_conf_senuelos()
        self.assertEqual([n for n in os.listdir(e.dir) if n.startswith(".senuelos")], [])
        self.assertFalse(os.path.exists(servicio.conf_senuelos()))

    def test_si_la_ruta_de_la_copia_es_un_enlace_se_reemplaza_sin_seguirlo(self):
        e = self._conf("ports = 2222\n")
        ajeno = os.path.join(e.dir, "ajeno.txt")
        with open(ajeno, "w", encoding="utf-8") as f:
            f.write("no tocar")
        os.symlink(ajeno, servicio.conf_senuelos())
        servicio.escribir_conf_senuelos()
        self.assertFalse(os.path.islink(servicio.conf_senuelos()))
        with open(ajeno, encoding="utf-8") as f:
            self.assertEqual(f.read(), "no tocar")
        self.assertEqual(core.load_config(servicio.conf_senuelos()).get("honeypot", "ports"), "2222")

    def _linux(self, honeypot="ports = 2222,3390\n", rc=None):
        """Prepara Linux con root y un systemctl falso; devuelve (entorno, orden de las acciones)."""
        e = self._conf(honeypot)
        orden = []
        rc = rc or {}
        self.real = servicio.escribir_conf_senuelos

        def run(cmd, timeout=20):
            orden.append(("systemctl", cmd[1:]))
            return rc.get(cmd[1], (0, ""))
        marcar = cli.endurecer._marcar_cambio_propio
        aceptar = mock.Mock(side_effect=lambda paths, **k: orden.append(("aceptar", sorted(paths))) or 0)
        referencia = mock.Mock(load=lambda: {}, accept=aceptar)
        for p in (self.mac(False), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(core, "run", side_effect=run),
                  mock.patch.object(cli.endurecer, "_marcar_cambio_propio", side_effect=lambda r: (orden.append(("anotar", sorted(r))), marcar(r))[0]),
                  mock.patch.object(cli.fim, "Fim", return_value=referencia),
                  mock.patch.object(servicio, "escribir_conf_senuelos", side_effect=lambda *a: (orden.append(("escribir", None)), self.real(*a))[1])):
            p.start(); self.addCleanup(p.stop)
        return e, orden

    def _salida(self, accion):
        with mock.patch("builtins.print") as pr:
            rc = cli.cmd_senuelos(argparse.Namespace(accion=accion))
        return rc, "\n".join(" ".join(str(x) for x in c.args) for c in pr.call_args_list)

    def test_linux_activar_anota_escribe_enciende_reinicia_y_acepta_en_ese_orden(self):
        e, orden = self._linux()
        rc, out = self._salida("activar")
        self.assertEqual(rc, 0)
        propios = sorted({os.path.realpath(servicio.conf_senuelos()), "/etc/systemd/system/multi-user.target.wants/sentinel-honeypot.service"})
        self.assertEqual([o[0] for o in orden], ["anotar", "escribir", "systemctl", "systemctl", "aceptar"])
        self.assertEqual(orden[0][1], propios); self.assertEqual(orden[-1][1], propios)
        self.assertEqual([o[1] for o in orden[2:4]], [["enable", "sentinel-honeypot.service"], ["restart", "sentinel-honeypot.service"]])
        self.assertIn("2222, 3390", out); self.assertEqual(core.load_config(servicio.conf_senuelos()).get("honeypot", "ports"), "2222,3390")

    def test_linux_activar_muestra_los_avisos_y_los_puertos_son_los_de_la_copia(self):
        self._linux("ports = 2222,xx\n")
        rc, out = self._salida("activar")
        self.assertEqual(rc, 0); self.assertIn("«xx»", out); self.assertIn("puertos 2222 en", out)

    def test_linux_desactivar_apaga_borra_la_copia_y_acepta(self):
        e, orden = self._linux()
        self.real()
        self.assertTrue(os.path.exists(servicio.conf_senuelos()))
        rc, out = self._salida("desactivar")
        self.assertEqual(rc, 0); self.assertFalse(os.path.exists(servicio.conf_senuelos()))
        self.assertEqual([o[0] for o in orden], ["anotar", "systemctl", "aceptar"])
        self.assertEqual(orden[1][1], ["disable", "--now", "sentinel-honeypot.service"])
        self.assertIn("Señuelos apagados", out)

    def test_linux_sin_root_se_rechaza_sin_tocar_nada(self):
        e, orden = self._linux()
        with mock.patch.object(core, "is_root", return_value=False):
            for accion in ("activar", "desactivar"):
                rc, out = self._salida(accion)
                self.assertEqual(rc, 1); self.assertIn("sudo sentinel senuelos " + accion, out)
        self.assertEqual(orden, []); self.assertFalse(os.path.exists(servicio.conf_senuelos()))

    def test_linux_si_systemctl_falla_se_informa_y_sale_con_1(self):
        e, orden = self._linux(rc={"restart": (1, "Failed to restart: unidad rota\n")})
        rc, out = self._salida("activar")
        self.assertEqual(rc, 1); self.assertIn("unidad rota", out); self.assertNotIn("Señuelos activados", out)
        # la copia ya quedó escrita: se acepta igual, o la vigilancia la tomaría por un archivo plantado
        self.assertTrue(os.path.exists(servicio.conf_senuelos())); self.assertEqual(orden[-1][0], "aceptar")

    def test_linux_estado_avisa_si_la_copia_no_esta_aplicada(self):
        e, orden = self._linux()
        with mock.patch.object(core, "run", return_value=(0, "active\n")):
            rc, out = self._salida("estado")             # activos y sin copia
            self.assertEqual(rc, 0); self.assertIn("activos", out); self.assertIn("no están aplicados", out); self.assertIn("sudo sentinel senuelos activar", out)
            self.real()
            self.assertNotIn("no están aplicados", self._salida("estado")[1])      # copia al día
            with open(e.dir + "/sentinel.conf", encoding="utf-8") as f:
                t = f.read()
            with open(e.dir + "/sentinel.conf", "w", encoding="utf-8") as f:
                f.write(t.replace("ports = 2222,3390", "ports = 2200"))
            self.assertIn("no están aplicados", self._salida("estado")[1])         # sentinel.conf cambió después
        with mock.patch.object(core, "run", return_value=(3, "inactive\n")):
            out = self._salida("estado")[1]
            self.assertIn("apagados", out); self.assertNotIn("no están aplicados", out)

    def test_los_archivos_de_los_senuelos_se_anotan_como_propios_antes_de_crearlos(self):
        e = helpers.Env(); self.addCleanup(e.close)
        vistos = []

        def activar(python, *a, **k):
            vistos.append(core.read_json(os.path.join(core.state_dir(), "self_changes.json"), {}).get("paths", []))
            return []
        with self.mac(), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(cli.pwd, "getpwnam"), \
             mock.patch.object(servicio, "activar_senuelos", side_effect=activar), mock.patch("builtins.print"):
            self.assertEqual(cli._senuelos_mac(argparse.Namespace(accion="activar")), 0)
        self.assertIn(os.path.realpath(servicio.ruta("honeypot")), vistos[0]); self.assertIn(os.path.realpath(servicio.conf_senuelos()), vistos[0])

    def test_en_linux_sigue_preguntando_a_systemd(self):
        with self.mac(False):
            self.assertEqual(servicio.estado("sentinel-monitor", lambda c, t=20: (self.calls.append(c) or (0, "active\n"))), "active")
        self.assertEqual(self.calls, [["systemctl", "is-active", "sentinel-monitor"]])


if __name__ == "__main__":
    unittest.main()
