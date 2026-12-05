import contextlib
import io
import os
import py_compile
import unittest
from unittest import mock

from helpers import Env
from sentinel import cli, core, excepciones, fim, hostcheck, pin, pkgcheck, servicio, trabajo


class RutinaTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.close)
        p = mock.patch.object(fim, "SELF_DIRS", (self.env.tree,))
        p.start(); self.addCleanup(p.stop)
        self.fim = fim.Fim(self.env.cfg, self.env.alerter, self.env.allow)
        self.src = self.env.write("pkg/mod.py", "def f():\n    return 1\n")
        self.pyc = os.path.join(self.env.tree, "pkg", "__pycache__", "mod.cpython-%d%d.pyc" % __import__("sys").version_info[:2])
        py_compile.compile(self.src, cfile=self.pyc, doraise=True)
        os.chmod(self.pyc, 0o644)

    def test_cache_que_coincide_con_su_codigo_se_reconoce(self):
        self.assertTrue(fim.cache_verificada(self.pyc, os.getuid()))

    def test_cache_alterada_no_se_acepta(self):
        otro = self.env.write("otro.py", "def f():\n    return 'troyano'\n")
        py_compile.compile(otro, cfile=self.pyc, doraise=True)
        self.assertFalse(fim.cache_verificada(self.pyc, os.getuid()))

    def test_cache_de_otro_dueno_no_se_abre(self):
        self.assertFalse(fim.cache_verificada(self.pyc, os.getuid() + 1))

    def test_cache_recompilada_no_avisa_y_pasa_a_la_referencia(self):
        self.fim.init()
        os.utime(self.src, (1, 1))
        py_compile.compile(self.src, cfile=self.pyc, doraise=True)
        os.chmod(self.pyc, 0o644)
        real = fim.cache_verificada
        with mock.patch.object(fim, "cache_verificada", lambda p: real(p, os.getuid())):
            self.assertEqual([r for r in self.fim.scan() if r["path"] == self.pyc], [])
            self.assertEqual(self.fim.scan(), [])
        self.assertFalse([e for e in self.env.events("low") if e["source"] == "fim"])

    def test_archivo_oficial_se_acepta_una_sola_vez(self):
        self.fim.init()
        with open(self.src, "w") as f:
            f.write("def f():\n    return 2\n")
        with mock.patch.object(pkgcheck, "is_pristine", lambda p, *a: p == self.src):
            self.assertEqual([r for r in self.fim.scan() if r["path"] == self.src], [])
        self.assertEqual([r for r in self.fim.scan() if r["path"] == self.src], [])

    def test_archivo_alterado_sigue_avisando(self):
        self.fim.init()
        with open(self.src, "w") as f:
            f.write("import os\n")
        self.assertTrue([r for r in self.fim.scan() if r["path"] == self.src])

    def test_cambio_de_permisos_de_un_oficial_sigue_avisando(self):
        self.fim.init()
        with open(self.src, "a") as f:
            f.write("# x\n")
        os.chmod(self.src, 0o666)
        with mock.patch.object(pkgcheck, "is_pristine", lambda p, *a: p == self.src):
            self.assertIn("perm", [r["kind"] for r in self.fim.scan() if r["path"] == self.src])


class RepeticionTests(unittest.TestCase):
    def _emitir_dos_veces(self, extra="", **kw):
        env = Env(extra=extra)
        self.addCleanup(env.close)
        t = [1_000_000.0]
        with mock.patch("time.time", lambda: t[0]):
            primero = env.alerter.emit(kw["sev"], kw["source"], kw["kind"], "algo", key="k")
            t[0] += 2 * 3600
            segundo = env.alerter.emit(kw["sev"], kw["source"], kw["kind"], "algo", key="k")
        return primero, segundo

    def test_lo_que_sigue_igual_no_se_repite_a_las_horas(self):
        for source, kind in (("fim", "modified"), ("host", "usb_nuevo"), ("host", "puerto_nuevo")):
            a, b = self._emitir_dos_veces(sev="high", source=source, kind=kind)
            self.assertIsNotNone(a, kind); self.assertIsNone(b, kind)

    def test_lo_critico_y_los_ataques_se_siguen_avisando(self):
        for sev, source, kind in (("critical", "fim", "modified"), ("high", "host", "conexion_sospechosa"), ("high", "auth", "fuerza_bruta")):
            self.assertIsNotNone(self._emitir_dos_veces(sev=sev, source=source, kind=kind)[1], kind)

    def test_con_cero_horas_vuelve_a_lo_de_antes(self):
        self.assertIsNotNone(self._emitir_dos_veces("[ruido]\nrepetir_cada_horas = 0", sev="high", source="fim", kind="modified")[1])


class PuertosEfimerosTests(unittest.TestCase):
    def _n(self, k, proc, scope):
        return hostcheck.norm_listener(k, {"proc": proc, "scope": scope, "port": int(k.split("/")[1])})

    def test_puertos_altos_locales_del_mismo_programa_son_el_mismo(self):
        self.assertEqual(self._n("tcp/40485", "claude", "solo local"), self._n("tcp/33903", "claude", "solo local"))
        self.assertEqual(self._n("udp/46525", "chrome", "172.22.0.1"), self._n("udp/52168", "chrome", "10.0.0.5"))

    def test_lo_alcanzable_desde_fuera_se_sigue_distinguiendo(self):
        self.assertNotEqual(self._n("tcp/40485", "claude", "todas las interfaces"), self._n("tcp/33903", "claude", "todas las interfaces"))
        self.assertNotEqual(self._n("tcp/40485", "claude", "solo local"), self._n("tcp/40485", "otro", "solo local"))
        self.assertNotEqual(self._n("tcp/8000", "php", "solo local"), self._n("tcp/8001", "php", "solo local"))
        self.assertNotEqual(self._n("tcp/40485", "?", "solo local"), self._n("tcp/33903", "?", "solo local"))


class ExcepcionesTests(unittest.TestCase):
    def _env(self, extra):
        env = Env(extra=extra)
        self.addCleanup(env.close)
        return env

    def test_de_fabrica_no_hay_excepciones(self):
        x = excepciones.Excepciones(self._env("").cfg)
        self.assertEqual((x.programas, x.carpetas_programas, x.carpetas_trabajo), (set(), [], []))

    def test_el_nombre_solo_no_basta(self):
        x = excepciones.Excepciones(self._env("[excepciones]\nprogramas = claude\ncarpetas_programas = /home/*/.config/Claude/*").cfg)
        self.assertTrue(x.programa_de_confianza("claude", "/home/ana/.config/Claude/claude-code/1/claude"))
        self.assertFalse(x.programa_de_confianza("claude", "/tmp/claude"))
        self.assertFalse(x.programa_de_confianza("otro", "/home/ana/.config/Claude/otro"))

    def test_no_se_pueden_exceptuar_carpetas_del_sistema_ni_la_personal_entera(self):
        for mala in ("/", "/etc", "/etc/ssh", "/usr/local/bin", "/home/ana", "/home/*/", "/var/lib/x", "relativa", "/var/../etc/x"):
            self.assertFalse(excepciones.carpetas_trabajo_validas(mala), mala)
        self.assertTrue(excepciones.carpetas_trabajo_validas("/var/www/mi-sitio,/home/ana/proyectos"))
        self.assertFalse(excepciones.carpetas_programas_validas("/tmp/*"))
        self.assertTrue(excepciones.carpetas_programas_validas(excepciones.EJEMPLO_CLAUDE["carpetas_programas"]))

    def _puertos(self, confiable, scope):
        env = self._env("[excepciones]\nprogramas = claude\ncarpetas_programas = /opt/herramientas/*")
        h = hostcheck.HostCheck(env.cfg, env.alerter, env.allow)
        vacio = {"listeners": {}, "usb": [], "modules": [], "accounts": {"users": [], "uid0": [], "empty": []}}
        con = dict(vacio, listeners={"tcp/40000": {"proc": "claude", "scope": scope, "port": 40000, "pid": 1}})
        from sentinel import core
        core.atomic_write_json(h.path, vacio)
        with mock.patch.object(h, "snapshot", lambda deep=False: con), mock.patch.object(hostcheck, "proc_scan", lambda *a: []), \
             mock.patch.object(hostcheck, "input_readers", lambda *a: []), mock.patch.object(hostcheck, "suspicious_connections", lambda *a: []), \
             mock.patch.object(excepciones.Excepciones, "pid_de_confianza", lambda self, n, p: confiable):
            return [e.kind for e in h.run()]

    def test_puerto_local_de_confianza_no_avisa_pero_el_expuesto_si(self):
        self.assertNotIn("puerto_nuevo", self._puertos(True, "solo local"))
        self.assertIn("puerto_nuevo", self._puertos(False, "solo local"))
        self.assertIn("puerto_nuevo", self._puertos(True, "todas las interfaces"))

    def test_carpeta_de_trabajo_calla_cambios_pero_no_una_puerta_trasera(self):
        env = Env()
        self.addCleanup(env.close)
        env.cfg.read_string("[excepciones]\ncarpetas_trabajo = " + env.tree + "/proyecto")
        env.cfg.set("fim", "www", env.tree)
        v = fim.Fim(env.cfg, env.alerter, env.allow)
        v.init()
        normal = env.write("proyecto/a.php", "<?php echo 1;\n")
        mala = env.write("proyecto/b.php", "<?php system($_GET['c']);\n")
        fuera = env.write("fuera.txt", "x")
        rutas = [r["path"] for r in v.scan()]
        self.assertNotIn(normal, rutas); self.assertIn(mala, rutas); self.assertIn(fuera, rutas)


class TrabajoTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.close)
        self.v = fim.Fim(self.env.cfg, self.env.alerter, self.env.allow)

    def test_durante_el_trabajo_los_cambios_se_aceptan_y_quedan_anotados(self):
        self.v.init()
        trabajo.iniciar(2)
        p = self.env.write("config.ini", "a=1")
        self.assertEqual(self.v.scan(), [])
        trabajo.terminar()
        self.assertEqual(self.v.scan(), [])
        notas = [e for e in self.env.events() if e["kind"] == "trabajo"]
        self.assertIn(p, notas[0]["data"]["paths"])

    def test_lo_critico_y_los_permisos_suid_siguen_avisando(self):
        self.v.init()
        trabajo.iniciar(2)
        suid = self.env.write("herramienta", "x", mode=0o4755)
        critico = self.env.write(".ssh/authorized_keys", "ssh-ed25519 AAAA")
        with mock.patch.object(fim, "classify", lambda p, w: "critical" if p == critico else "medium"):
            rutas = [r["path"] for r in self.v.scan()]
        self.assertIn(suid, rutas); self.assertIn(critico, rutas)

    def test_caduca_solo_y_no_admite_duraciones_largas(self):
        for mala in (0, 13, -1):
            with self.assertRaises(ValueError):
                trabajo.iniciar(mala)
        t = [1_000_000.0]
        with mock.patch("time.time", lambda: t[0]):
            trabajo.iniciar(1)
            self.assertTrue(trabajo.activo())
            t[0] += 3601
            self.assertIsNone(trabajo.activo())


class ExcepcionesMacTests(unittest.TestCase):
    def test_en_mac_la_carpeta_personal_entera_tampoco_vale(self):
        for mala in ("/Users/ana", "/Users/*", "/private/var/db", "/Library/LaunchDaemons"):
            self.assertFalse(excepciones.carpetas_trabajo_validas(mala), mala)
        self.assertTrue(excepciones.carpetas_trabajo_validas("/Users/ana/proyectos"))
        self.assertTrue(excepciones.carpetas_programas_validas(excepciones.EJEMPLO_CLAUDE_MAC["carpetas_programas"]))

    def test_sin_proc_la_ruta_del_programa_sale_de_libproc(self):
        env = Env(extra="[excepciones]\nprogramas = claude\ncarpetas_programas = /Users/*/.claude/*")
        self.addCleanup(env.close)
        x = excepciones.Excepciones(env.cfg)
        with mock.patch.object(excepciones.plataforma, "tiene_proc", lambda: False):
            for ruta, esperado in (("/Users/ana/.claude/local/claude", True), ("/private/tmp/claude", False), (None, False)):
                with mock.patch.object(excepciones.procmac, "ruta_real", lambda pid, r=ruta: r):
                    self.assertEqual(x.pid_de_confianza("claude", 10), esperado, ruta)


class ReinicioAutorizadoTests(unittest.TestCase):
    def test_guardar_ajustes_o_excepciones_reinicia_sin_parecer_un_ataque(self):
        env = Env()
        self.addCleanup(env.close)
        pasos = []
        with mock.patch.object(core, "is_root", lambda: True), mock.patch.object(cli, "_hay_servicios", lambda: True), \
             mock.patch.object(core, "conf_path", lambda: "/etc/sentinel/sentinel.conf"), mock.patch.object(core, "set_setting", lambda *a, **k: None), \
             mock.patch.object(cli, "_cambio_propio_de_config", lambda: None), mock.patch.object(pin, "authorize_stop", lambda *a: pasos.append("autorizar")), \
             mock.patch.object(servicio, "reiniciar_monitor", lambda *a: pasos.append("reiniciar")), mock.patch.object(pin, "required", lambda: False), \
             contextlib.redirect_stdout(io.StringIO()):
            cli.main(["config", "update.auto=no"])
            cli.main(["excepciones", "claude"])
        self.assertEqual(pasos, ["autorizar", "reiniciar"] * 2)


class RafagaTests(unittest.TestCase):
    def setUp(self):
        self.env = Env()
        self.addCleanup(self.env.close)
        self.v = fim.Fim(self.env.cfg, self.env.alerter, self.env.allow)

    def _avisos(self):
        return [e for e in self.env.events() if e["source"] == "fim"]

    def test_un_cambio_masivo_deja_un_solo_resumen_y_no_se_repite(self):
        rutas = [self.env.write(f"sitio/img/{i}.png", "x") for i in range(60)]
        self.v.init()
        for p in rutas:
            os.chmod(p, 0o600)
        self.assertEqual(len(self.v.scan()), 60)
        self.assertEqual([e["kind"] for e in self._avisos()], ["rafaga"])
        self.v.scan()
        self.assertEqual(len(self._avisos()), 1)

    def test_llegando_por_tandas_no_pasa_del_tope(self):
        rutas = [self.env.write(f"sitio/{i}.txt", "x") for i in range(80)]
        self.v.init()
        for i in range(0, 80, 10):
            tanda = rutas[i:i + 10]
            for p in tanda:
                os.chmod(p, 0o600)
            self.v.scan(paths=tanda)
        clases = [e["kind"] for e in self._avisos()]
        self.assertEqual(clases.count("rafaga"), 1)
        self.assertLessEqual(len(clases), 21)

    def test_otra_tanda_en_la_misma_carpeta_se_vuelve_a_avisar(self):
        rutas = [self.env.write(f"sitio/img/{i}.png", "x") for i in range(60)]
        self.v.init()
        for p in rutas[:30]:
            os.chmod(p, 0o600)
        self.v.scan()
        for p in rutas[30:]:
            os.chmod(p, 0o600)
        with mock.patch.object(core, "now", return_value=core.now() + 3600):          # una hora después
            self.v.scan(); self.v.scan()
        self.assertEqual([e["kind"] for e in self._avisos()], ["rafaga", "rafaga"])

    def test_si_se_deshace_y_vuelve_a_pasar_se_avisa_otra_vez(self):
        p = self.env.write("sitio/a.txt", "x"); self.v.init(); modo = os.stat(p).st_mode & 0o777
        for _ in range(2):
            os.chmod(p, 0o600); self.v.scan(); self.v.scan()                           # sigue igual: un solo aviso
            os.chmod(p, modo); self.v.scan()
        self.assertEqual([e["kind"] for e in self._avisos()], ["perm", "perm"])

    def test_una_tanda_aceptada_que_se_repite_se_avisa(self):
        rutas = [self.env.write(f"sitio/img/{i}.png", "x") for i in range(30)]
        self.v.init(); modo = os.stat(rutas[0]).st_mode & 0o777
        for _ in range(2):
            for p in rutas:
                os.chmod(p, 0o600)
            self.v.scan()
            for p in rutas:
                os.chmod(p, modo)
            self.v.scan()
            self.v.accept(rutas)
        self.assertEqual([e["kind"] for e in self._avisos()].count("rafaga"), 2)

    def test_pocos_cambios_y_lo_grave_se_avisan_uno_por_uno(self):
        rutas = [self.env.write(f"sitio/{i}.txt", "x") for i in range(30)]
        self.v.init()
        for p in rutas:
            os.chmod(p, 0o600)
        with mock.patch.object(fim, "classify", lambda p, w: "critical"):
            self.v.scan()
        self.assertNotIn("rafaga", [e["kind"] for e in self._avisos()])

    def test_marcar_normal_acepta_solo_las_rutas_listadas_no_la_carpeta(self):
        from sentinel import normal
        e = {"source": "fim", "kind": "rafaga", "sev": "medium", "data": {"path": "/var/www/html/sitio", "paths": ["/var/www/html/sitio/a.png", "/var/www/html/sitio/b.png"], "total": 2}}
        self.assertEqual(normal.args_for(e), ["baseline", "accept", "--solo", "/var/www/html/sitio/a.png", "/var/www/html/sitio/b.png"])
        cortada = {"source": "fim", "kind": "rafaga", "sev": "medium", "data": {"path": "/var/www/html/sitio", "paths": ["/var/www/html/sitio/a.png"], "total": 500}}
        self.assertIsNone(normal.args_for(cortada))                                       # lista cortada: no se acepta a medias
        self.assertIsNone(normal.args_for({"source": "fim", "kind": "rafaga", "sev": "medium", "data": {"path": "/var/www/html/sitio"}}))     # aviso de una versión anterior
        self.assertEqual(fim.carpeta_de_rafaga("/var/www/html/sitio/a/b/c.png"), "/var/www/html/sitio")

    def test_la_rafaga_anota_las_rutas_y_aceptarla_deja_el_thumb_php_avisado_aparte(self):
        from sentinel import normal
        rutas = [self.env.write(f"sitio/{i}.png", "x") for i in range(30)]
        thumb = self.env.write("sitio/thumb.php", "<?php ?>")
        self.v.init()
        for p in rutas:
            os.chmod(p, 0o600)
        os.chmod(thumb, 0o666)
        self.v.scan()
        r = next(e for e in self._avisos() if e["kind"] == "rafaga")
        self.assertEqual((sorted(r["data"]["paths"]), r["data"]["total"]), (sorted(rutas), 30))
        args = normal.args_for(r)
        self.assertEqual(args[:3], ["baseline", "accept", "--solo"])
        self.v.accept(args[3:], exacto=True)
        self.assertEqual(self.v.load()["files"][rutas[0]]["mode"] & 0o777, 0o600)         # lo listado quedó aceptado
        self.assertNotEqual(self.v.load()["files"][thumb]["mode"] & 0o777, 0o666)          # lo que se avisó aparte, no


if __name__ == "__main__":
    unittest.main()
