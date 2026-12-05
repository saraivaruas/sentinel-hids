import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import unittest
import urllib.error
from unittest import mock

from helpers import Env, core
from sentinel import update, ui

REPO = "saraivaruas/sentinel-hids"
BASE = f"https://github.com/{REPO}/releases/download/v2.2.0/"
DEB = b"contenido-del-paquete"
SUMS = (hashlib.sha256(DEB).hexdigest() + "  sentinel_2.2.0_all.deb\n" + "0" * 64 + "  otro.tar.gz\n")


def release(tag="v2.2.0", **k):
    return {"tag_name": tag, "draft": False, "prerelease": False, "body": "Novedades: expedientes", "html_url": f"https://github.com/{REPO}/releases/tag/{tag}", "published_at": "2026-11-01T00:00:00Z",
            "assets": [{"name": "sentinel_2.2.0_all.deb", "browser_download_url": BASE + "sentinel_2.2.0_all.deb"}, {"name": "SHA256SUMS", "browser_download_url": BASE + "SHA256SUMS"},
                       {"name": "malo.deb", "browser_download_url": "https://evil.example/malo.deb"}], **k}


class VersionTests(unittest.TestCase):
    def test_comparacion(self):
        self.assertTrue(update.vtuple("2.10.0") > update.vtuple("2.9.9")); self.assertTrue(update.vtuple("v2.1.0") > update.vtuple("2.0.0")); self.assertEqual(update.vtuple("2.1"), (2, 1, 0))

    def test_parseo_de_la_publicacion(self):
        r = update.parse_release(release(), REPO)
        self.assertEqual(r["version"], "2.2.0"); self.assertNotIn("malo.deb", r["assets"])        # los archivos de otros servidores se descartan
        self.assertIsNone(update.parse_release(release(draft=True), REPO)); self.assertIsNone(update.parse_release(release(prerelease=True), REPO)); self.assertIsNone(update.parse_release({}, REPO))

    def test_huellas(self):
        self.assertEqual(update.expected_hash(SUMS, "sentinel_2.2.0_all.deb"), hashlib.sha256(DEB).hexdigest()); self.assertIsNone(update.expected_hash(SUMS, "no-existe")); self.assertIsNone(update.expected_hash("basura", "x"))

    def test_redireccion_a_servidor_ajeno_se_rechaza(self):
        class R:
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def geturl(s): return "https://evil.example/archivo"
            def read(s, n): return b"x"
        with mock.patch.object(update.urllib.request, "urlopen", return_value=R()):
            with self.assertRaises(ValueError):
                update._get("https://github.com/x")


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.e = Env()

    def tearDown(self):
        self.e.close()

    def test_detecta_version_nueva_y_usa_cache(self):
        with mock.patch.object(update, "_get", return_value=json.dumps(release()).encode()) as g:
            r = update.check(self.e.cfg, current="2.1.0")
            self.assertEqual((r["available"], r["latest"]), (True, "2.2.0")); self.assertIn("expedientes", r["notes"])
            update.check(self.e.cfg, current="2.1.0"); self.assertEqual(g.call_count, 1)                    # la segunda sale de la caché
            self.assertFalse(update.check(self.e.cfg, force=True, current="2.2.0")["available"])           # ya está al día

    def test_desactivado_no_consulta(self):
        self.e.cfg.set("update", "check", "no")
        with mock.patch.object(update, "_get", side_effect=AssertionError("no debe consultar")):
            self.assertFalse(update.check(self.e.cfg, current="2.1.0")["enabled"])

    def test_errores_comprensibles(self):
        with mock.patch.object(update, "_get", side_effect=urllib.error.HTTPError("u", 404, "x", {}, None)):
            self.assertEqual(update.check(self.e.cfg, force=True, current="2.1.0")["error"], "sin_publicaciones")
        with mock.patch.object(update, "_get", side_effect=urllib.error.URLError("sin red")):
            r = update.check(self.e.cfg, force=True, current="2.1.0"); self.assertEqual(r["error"], "sin_conexion"); self.assertFalse(r["available"])
        self.assertIn("conexión", update.error_text("sin_conexion"))


class InstallBase:
    def setUp(self):
        self.e = Env()
        self.info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True, "asset_urls": update.parse_release(release(), REPO)["assets"]}
        self.e.cfg.set("update", "require_signature", "no")       # estas pruebas comprueban la huella; la firma tiene las suyas más abajo
        o = mock.patch.object(update, "origen", return_value="deb"); self.origen = o.start(); self.addCleanup(o.stop)       # nada de dpkg-query de verdad

    def tearDown(self):
        self.e.close()

    def run_install(self, deb=DEB, sums=SUMS, root=True, field="Package: sentinel\nVersion: 2.2.0\n", apt_rc=0, prueba=(True, "")):
        get = lambda url, t=8, limit=0: sums.encode() if url.endswith("SHA256SUMS") else deb
        apt = mock.Mock(return_value=mock.Mock(returncode=apt_rc, stdout="", stderr="error de apt"))
        import subprocess
        with mock.patch.object(core, "is_root", return_value=root), mock.patch.object(update, "check", return_value=self.info), mock.patch.object(update, "_get", side_effect=get), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), mock.patch.object(core, "run", return_value=(0, field)), mock.patch.object(subprocess, "run", apt), \
             mock.patch.object(update, "comprobar_codigo", return_value=prueba) as self.prueba, mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None):
            return update.install(self.e.cfg, log=lambda *a: None), apt


class InstallTests(InstallBase, unittest.TestCase):
    def test_sin_clave_instalada_auto_y_yes_no_instalan_nada(self):
        for politica in ("auto", "yes"):
            self.e.cfg.set("update", "require_signature", politica)
            (ok, msg), apt = self.run_install()
            self.assertFalse(ok, politica); self.assertFalse(apt.called, politica)
            self.assertIn("clave de firma", msg); self.assertIn("reinstala", msg); self.assertIn("require_signature = no", msg)

    def test_con_clave_pero_sin_firma_en_la_publicacion_no_instala(self):
        clave = os.path.join(self.e.dir, "clave.asc"); open(clave, "w").write("x")
        self.e.cfg.set("update", "require_signature", "auto")
        with mock.patch.dict(os.environ, {"SENTINEL_RELEASE_KEY": clave}):
            (ok, msg), apt = self.run_install()
        self.assertFalse(ok); self.assertIn("firma", msg); self.assertFalse(apt.called)

    def test_con_no_explicito_se_conforma_con_la_huella_y_avisa(self):
        avisos = []
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info), \
             mock.patch.object(update, "_get", side_effect=lambda url, t=8, limit=0: SUMS.encode() if url.endswith("SHA256SUMS") else DEB), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), mock.patch.object(core, "run", return_value=(0, "Package: sentinel\nVersion: 2.2.0\n")), \
             mock.patch.object(subprocess, "run", mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))), \
             mock.patch.object(update, "comprobar_codigo", return_value=(True, "")), mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None):
            ok, msg = update.install(self.e.cfg, log=avisos.append)
        self.assertTrue(ok, msg); self.assertTrue(any("require_signature = no" in a for a in avisos))

    def test_instala_cuando_todo_coincide(self):
        (ok, msg), apt = self.run_install()
        self.assertTrue(ok, msg); cmd = apt.call_args[0][0]
        self.assertEqual(cmd[:4], ["apt-get", "install", "-y", "--no-install-recommends"]); self.assertIn("Dpkg::Options::=--force-confold", cmd); self.assertTrue(cmd[-1].endswith("sentinel_2.2.0_all.deb"))

    def test_huella_distinta_no_instala_nada(self):
        (ok, msg), apt = self.run_install(deb=b"archivo-alterado")
        self.assertFalse(ok); self.assertIn("huella", msg.lower()); self.assertFalse(apt.called)

    def test_sin_huella_publicada_no_instala(self):
        (ok, _), apt = self.run_install(sums="nada\n"); self.assertFalse(ok); self.assertFalse(apt.called)

    def test_paquete_con_otro_nombre_o_version_no_instala(self):
        for field in ("Package: otro\nVersion: 2.2.0\n", "Package: sentinel\nVersion: 9.9.9\n"):
            (ok, msg), apt = self.run_install(field=field); self.assertFalse(ok); self.assertFalse(apt.called)

    def test_exige_administrador(self):
        (ok, msg), apt = self.run_install(root=False); self.assertFalse(ok); self.assertIn("administrador", msg); self.assertFalse(apt.called)

    def test_si_apt_falla_lo_dice(self):
        (ok, msg), _ = self.run_install(apt_rc=100); self.assertFalse(ok); self.assertIn("falló", msg)

    def test_no_instala_si_ya_esta_al_dia(self):
        self.info["available"] = False
        (ok, msg), apt = self.run_install(); self.assertTrue(ok); self.assertIn("última versión", msg); self.assertFalse(apt.called)

    def test_archivo_de_otro_servidor_en_la_publicacion_se_rechaza(self):
        self.info["asset_urls"]["sentinel_2.2.0_all.deb"] = "https://evil.example/sentinel_2.2.0_all.deb"
        (ok, msg), apt = self.run_install(); self.assertFalse(ok); self.assertFalse(apt.called)


class RegistroTests(InstallBase, unittest.TestCase):
    """Cada intento de instalar deja `update_ultimo.json` con la etapa en que terminó."""

    def reg(self):
        return update.ultimo()

    def test_exito_deja_listo(self):
        (ok, _), _ = self.run_install(); self.assertTrue(ok)
        r = self.reg(); self.assertEqual((r["ok"], r["etapa"], r["desde"], r["hacia"], r["automatica"]), (True, "listo", "2.1.0", "2.2.0", False))
        self.assertIsNone(r["vuelta_atras"]); self.assertEqual(os.stat(update.ultimo_path()).st_mode & 0o777, 0o644)

    def test_fallos_dejan_su_etapa(self):
        casos = [({"deb": b"alterado"}, "huella"), ({"field": "Package: otro\nVersion: 2.2.0\n"}, "paquete"), ({"apt_rc": 100}, "instalacion")]
        for k, etapa in casos:
            self.run_install(**k)
            r = self.reg(); self.assertEqual((r["ok"], r["etapa"]), (False, etapa), etapa); self.assertTrue(r["motivo"])
        self.e.cfg.set("update", "require_signature", "yes")
        self.run_install(); self.assertEqual(self.reg()["etapa"], "clave")
        clave = os.path.join(self.e.dir, "clave.asc"); open(clave, "w").write("x")
        with mock.patch.dict(os.environ, {"SENTINEL_RELEASE_KEY": clave}):
            self.run_install()
        self.assertEqual(self.reg()["etapa"], "firma")

    def test_descarga_que_falla(self):
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info), mock.patch.object(update, "_get", side_effect=OSError("sin red")), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"):
            ok, _ = update.install(self.e.cfg, log=lambda *a: None)
        self.assertFalse(ok); self.assertEqual(self.reg()["etapa"], "descarga")

    def test_sin_version_nueva_o_sin_permiso_no_registra(self):
        self.info["available"] = False; self.run_install(); self.assertIsNone(self.reg())
        self.info["available"] = True; self.run_install(root=False); self.assertIsNone(self.reg())

    def test_descripcion(self):
        self.run_install(deb=b"alterado")
        t = update.describir(self.reg()); self.assertIn("2.1.0", t); self.assertIn("2.2.0", t); self.assertIn("huella", t)
        self.run_install(); self.assertIn("listo", update.describir(self.reg())); self.assertEqual(update.describir(None), "")

    def test_automatica_sin_clave_se_registra_y_status_lo_muestra(self):
        cfg = core.load_config()
        with mock.patch.object(update, "check", lambda *a, **k: {"current": "2.1.0", "latest": "2.2.0", "available": True, "error": None}), mock.patch.dict(os.environ, {"SNAP": ""}), \
             mock.patch.object(update.plataforma, "ES_MAC", False):
            ok, _ = update.automatica(cfg)
        r = self.reg(); self.assertFalse(ok); self.assertEqual((r["etapa"], r["automatica"], r["hacia"]), ("clave", True, "2.2.0"))

    def test_status_muestra_la_ultima_actualizacion(self):
        import contextlib, io
        from sentinel import cli, servicio
        self.run_install(deb=b"alterado")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), mock.patch.object(servicio, "estado", return_value="active"), mock.patch.object(update, "origen", return_value="deb"):
            cli.cmd_status(None)
        lin = [l for l in buf.getvalue().splitlines() if "última actualización" in l]
        self.assertEqual(len(lin), 1); self.assertIn("2.2.0", lin[0]); self.assertIn("huella", lin[0])


class ComprobarCodigoTests(unittest.TestCase):
    """Antes de instalar se prueba el código nuevo en un proceso aparte, con el Python que usa el monitor."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def arbol(self, core_py='VERSION = "2.2.0"\n', cli_py=""):
        raiz = os.path.join(self.e.dir, "nuevo"); os.makedirs(os.path.join(raiz, "sentinel"))
        for n, t in (("__init__", ""), ("core", core_py), ("monitor", ""), ("cli", cli_py), ("update", "")):
            open(os.path.join(raiz, "sentinel", n + ".py"), "w").write(t)
        return raiz

    def test_arbol_bueno_pasa(self):
        ok, why = update.comprobar_codigo(self.arbol(), "2.2.0", python=sys.executable); self.assertTrue(ok, why)

    def test_arbol_con_error_de_sintaxis_no_pasa_y_lo_explica(self):
        ok, why = update.comprobar_codigo(self.arbol(cli_py="def roto(:\n"), "2.2.0", python=sys.executable)
        self.assertFalse(ok); self.assertIn("2.2.0", why); self.assertIn("no funciona con el Python 3.", why); self.assertIn("No se instaló nada", why)

    def test_version_distinta_a_la_anunciada_no_pasa(self):
        ok, why = update.comprobar_codigo(self.arbol(), "2.3.0", python=sys.executable); self.assertFalse(ok); self.assertIn("2.3.0", why)

    def test_no_deja_archivos_en_el_arbol_ni_lee_la_carpeta_actual(self):
        raiz = self.arbol(); update.comprobar_codigo(raiz, "2.2.0", python=sys.executable)
        self.assertFalse(os.path.exists(os.path.join(raiz, "sentinel", "__pycache__")))        # -B

    def test_subproceso_simulado_usa_i_b_y_tope_de_60_s(self):
        run = mock.Mock(return_value=(0, "python 3.11\n2.2.0\n"))
        self.assertEqual(update.comprobar_codigo("/x", "2.2.0", python="/usr/bin/python3", run=run), (True, ""))
        cmd, tope = run.call_args[0]
        self.assertEqual(cmd[:3], ["/usr/bin/python3", "-I", "-B"]); self.assertEqual(cmd[-1], "/x"); self.assertEqual(tope, 60)
        for modulo in ("sentinel.core", "sentinel.monitor", "sentinel.cli", "sentinel.update"):
            self.assertIn(modulo, cmd[4])

    def test_fallo_simulado_nombra_el_python(self):
        ok, why = update.comprobar_codigo("/x", "2.2.0", python="/p", run=mock.Mock(return_value=(1, "python 3.8\nTraceback...\nSyntaxError: x\n")))
        self.assertFalse(ok); self.assertIn("La versión 2.2.0 no funciona con el Python 3.8 de este equipo", why); self.assertIn("SyntaxError", why)
        ok, why = update.comprobar_codigo("/x", "2.2.0", python="/p", run=mock.Mock(return_value=(127, "timed out")))
        self.assertFalse(ok); self.assertIn("a tiempo", why)

    def test_python_del_monitor_linux_y_mac(self):
        py = sys.executable
        with mock.patch.object(update.plataforma, "ES_MAC", False):
            run = mock.Mock(return_value=(0, f"{{ path={py} ; argv[]={py} -m sentinel monitor ; ignore_errors=no }}\n"))
            self.assertEqual(update.python_del_monitor(run), py); self.assertEqual(run.call_args[0][0][:2], ["systemctl", "show"])
            self.assertEqual(update.python_del_monitor(mock.Mock(return_value=(1, ""))), sys.executable)             # sin systemd
        with mock.patch.object(update.plataforma, "ES_MAC", True):
            d = os.path.join(self.e.dir, "opt"); os.makedirs(d); open(os.path.join(d, "python"), "w").write(py + "\n")
            self.assertEqual(update.python_del_monitor(destino=d), py)
            os.remove(os.path.join(d, "python")); self.assertEqual(update.python_del_monitor(destino=d), sys.executable)
            open(os.path.join(d, "python"), "w").write("/no/existe/python3\n"); self.assertEqual(update.python_del_monitor(destino=d), sys.executable)


class PruebaAntesDeInstalarTests(InstallBase, unittest.TestCase):
    def test_si_la_prueba_falla_no_se_instala_nada(self):
        (ok, msg), apt = self.run_install(prueba=(False, "La versión 2.2.0 no funciona con el Python 3.8 de este equipo (x). No se instaló nada."))
        self.assertFalse(ok); self.assertIn("no funciona con el Python", msg); self.assertFalse(apt.called)
        self.assertEqual((update.ultimo()["etapa"], update.ultimo()["ok"]), ("comprobacion", False))

    def test_la_prueba_ve_el_arbol_extraido_del_deb(self):
        (ok, _), apt = self.run_install(); self.assertTrue(ok)
        raiz, version = self.prueba.call_args[0][:2]
        self.assertTrue(raiz.endswith(os.path.join("deb-x", "opt", "sentinel"))); self.assertEqual(version, "2.2.0")

    def test_si_dpkg_no_puede_abrir_el_paquete_no_se_instala(self):
        def corre(cmd, t=20):
            return (0, "Package: sentinel\nVersion: 2.2.0\n") if "--field" in cmd else (2, "paquete dañado")
        import subprocess
        apt = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info), \
             mock.patch.object(update, "_get", side_effect=lambda url, t=8, limit=0: SUMS.encode() if url.endswith("SHA256SUMS") else DEB), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), mock.patch.object(core, "run", side_effect=corre), mock.patch.object(subprocess, "run", apt):
            ok, msg = update.install(self.e.cfg, log=lambda *a: None)
        self.assertFalse(ok); self.assertIn("paquete", msg); self.assertFalse(apt.called)


_CORRER_DE_VERDAD = subprocess.run


class FalsoSistema:
    """Un equipo de mentira: reloj que solo avanza al dormir, un monitor que escribe su latido y un `run` que contesta como systemctl y apt."""

    def __init__(self, corriendo="2.1.0", activo=True):
        self.t = 1000.0
        self.corriendo, self.activo = corriendo, activo
        self.ordenes = []
        self.apt_vuelta_rc = 0
        self.destino = None

    def reloj(self):
        return self.t

    def latido(self):
        if self.activo and self.corriendo:
            core.atomic_write_json(os.path.join(core.state_dir(), "heartbeat.json"), {"epoch": self.t, "pid": 1, "version": self.corriendo}, 0o644)

    def dormir(self, s):
        self.t += s
        self.latido()

    def run(self, cmd, timeout=20):
        self.ordenes.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, "active\n" if self.activo else "activating\n"
        if cmd[:1] == ["systemctl"] and cmd[1] in ("stop", "start"):
            self.activo = cmd[1] == "start"
            if self.activo and self.destino:                       # el monitor arranca con el código que haya en la carpeta
                self.corriendo = open(os.path.join(self.destino, "version")).read()
            return 0, ""
        if cmd[:1] == ["env"] and "apt-get" in cmd:                  # la vuelta atrás de un .deb
            if self.apt_vuelta_rc == 0:
                self.corriendo, self.activo = self.version_de(cmd[-1]), True
            return self.apt_vuelta_rc, "error de apt" if self.apt_vuelta_rc else ""
        if cmd[:2] == ["cp", "-a"]:
            r = _CORRER_DE_VERDAD(cmd, capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr
        return 0, ""

    @staticmethod
    def version_de(path):
        return re.search(r"(\d+\.\d+\.\d+)", os.path.basename(path)).group(1)


class ArranqueTests(unittest.TestCase):
    """Después de instalar se espera a que el monitor arranque con la versión nueva; si no, se vuelve a la anterior."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.e.cfg.set("update", "require_signature", "no")
        self.sis = FalsoSistema()
        self.o = mock.patch.object(update, "origen", return_value="deb"); self.origen = self.o.start(); self.addCleanup(self.o.stop)
        self.info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True, "asset_urls": update.parse_release(release(), REPO)["assets"]}
        self.destino = os.path.join(self.e.dir, "opt", "sentinel"); os.makedirs(self.destino); self.sis.destino = self.destino
        for p in (mock.patch.object(update, "DESTINO", self.destino), mock.patch.object(update.plataforma, "ES_MAC", False), mock.patch.object(update, "comprobar_codigo", return_value=(True, "")),
                  mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=self.info)):
            p.start(); self.addCleanup(p.stop)

    def avisos(self):
        return [ev for ev in core.read_events(0) if ev["source"] == "update"]

    # ---- .deb
    def instalar_deb(self, nueva_arranca=True, camino=("deb", ""), vuelta_rc=0, automatica=False, monitor_activo=True, apt_rc=0):
        self.sis.apt_vuelta_rc = vuelta_rc

        def apt(cmd, **k):                                  # lo que hace apt-get al instalar la versión nueva
            if apt_rc == 0:
                self.sis.corriendo, self.sis.activo = ("2.2.0", True) if nueva_arranca else (None, False)
            return mock.Mock(returncode=apt_rc, stdout="", stderr="error de apt")
        get = lambda url, t=8, limit=0: SUMS.encode() if url.endswith("SHA256SUMS") else DEB
        viejo = os.path.join(self.e.dir, "sentinel_2.1.0_all.deb"); open(viejo, "w").write("viejo")
        prep = ({"tipo": "deb", "deb": viejo}, "") if camino[0] == "deb" else (None, camino[1])
        with mock.patch.object(update, "_get", side_effect=get), mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}"), \
             mock.patch.object(core, "run", return_value=(0, "Package: sentinel\nVersion: 2.2.0\n")), mock.patch.object(subprocess, "run", side_effect=apt), \
             mock.patch.object(update, "preparar_vuelta", return_value=prep), mock.patch.object(update, "_monitor_activo", return_value=monitor_activo):
            return update.install(self.e.cfg, log=lambda *a: None, automatica=automatica, run=self.sis.run, dormir=self.sis.dormir, reloj=self.sis.reloj)

    def test_deb_arranca_bien_guarda_la_copia_y_no_avisa(self):
        ok, msg = self.instalar_deb(); self.assertTrue(ok, msg); self.assertEqual(update.ultimo()["etapa"], "listo"); self.assertEqual(self.avisos(), [])
        d = update.carpeta_paquetes(); self.assertEqual(os.listdir(d), ["sentinel_2.2.0_all.deb"])
        self.assertEqual(os.stat(d).st_mode & 0o777, 0o700); self.assertEqual(os.stat(os.path.join(d, "sentinel_2.2.0_all.deb")).st_mode & 0o777, 0o600)

    def test_deb_no_arranca_y_vuelve_bien(self):
        ok, msg = self.instalar_deb(nueva_arranca=False, automatica=True)
        r = update.ultimo(); self.assertFalse(ok); self.assertIn("no arrancó", msg); self.assertIn("se volvió a la 2.1.0", msg)
        self.assertEqual((r["etapa"], r["ok"], r["vuelta_atras"]), ("arranque", False, "hecha")); self.assertEqual(self.sis.corriendo, "2.1.0")
        orden = [c for c in self.sis.ordenes if "apt-get" in c][0]
        self.assertIn("--allow-downgrades", orden); self.assertIn("--no-install-recommends", orden); self.assertIn("Dpkg::Options::=--force-confold", orden); self.assertTrue(orden[-1].endswith("sentinel_2.1.0_all.deb"))
        a = self.avisos(); self.assertEqual((len(a), a[0]["sev"]), (1, "high"))
        self.assertIsNone(update.paquete_guardado("2.2.0"))              # lo que no arrancó no se guarda

    def test_deb_no_arranca_y_la_vuelta_falla_es_critica(self):
        ok, msg = self.instalar_deb(nueva_arranca=False, vuelta_rc=100)
        r = update.ultimo(); self.assertFalse(ok); self.assertEqual((r["etapa"], r["vuelta_atras"]), ("vuelta_atras", "fallida")); self.assertIn("detenido", msg)
        self.assertEqual(self.avisos()[-1]["sev"], "critical")

    def test_deb_no_arranca_y_no_hay_copia(self):
        ok, msg = self.instalar_deb(nueva_arranca=False, camino=("ninguno", "no hay copia de la versión 2.1.0"))
        r = update.ultimo(); self.assertFalse(ok); self.assertIn("no hay camino de vuelta", msg); self.assertEqual((r["etapa"], r["vuelta_atras"]), ("vuelta_atras", "fallida"))
        self.assertEqual(self.avisos()[-1]["sev"], "critical"); self.assertFalse([c for c in self.sis.ordenes if "apt-get" in c])

    def test_sin_copia_pero_arranca_bien_lo_deja_dicho(self):
        ok, msg = self.instalar_deb(camino=("ninguno", "sin red")); self.assertTrue(ok); self.assertIn("no hubo camino de vuelta: sin red", msg)

    def test_sin_systemd_o_monitor_parado_no_se_comprueba_y_se_anota(self):
        for activo, frase in ((None, "no hay systemd"), (False, "no estaba en marcha")):
            antes = self.sis.t
            ok, msg = self.instalar_deb(monitor_activo=activo); self.assertTrue(ok, msg); self.assertIn(frase, msg); self.assertIn("No se comprobó el arranque", msg)
            self.assertEqual(self.sis.t, antes)                                  # no esperó nada

    def test_si_apt_falla_no_se_espera_ni_se_vuelve_atras(self):
        ok, msg = self.instalar_deb(apt_rc=100); self.assertFalse(ok); self.assertEqual(update.ultimo()["etapa"], "instalacion"); self.assertEqual(self.sis.t, 1000.0)

    def test_automatica_no_reintenta_una_version_que_hizo_volver_atras(self):
        self.instalar_deb(nueva_arranca=False)
        clave = os.path.join(self.e.dir, "clave.asc"); open(clave, "w").write("x")
        with mock.patch.dict(os.environ, {"SENTINEL_RELEASE_KEY": clave, "SNAP": ""}), mock.patch.object(update, "install") as inst:
            ok, msg = update.automatica(self.e.cfg)
        self.assertTrue(ok); self.assertIn("no se reintenta", msg); inst.assert_not_called()

    # ---- tarball (Linux)
    def instalar_tarball(self, nueva_arranca=True, vuelta_ok=True):
        self.origen.return_value = "tarball"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            info = tarfile.TarInfo("sentinel-2.2.0/install.sh"); info.size = 2; info.mode = 0o755; t.addfile(info, io.BytesIO(b"#!"))
        tgz = buf.getvalue(); sums = hashlib.sha256(tgz).hexdigest() + "  sentinel-2.2.0.tar.gz\n"
        base = f"https://github.com/{REPO}/releases/download/v2.2.0/"
        self.info["asset_urls"] = {n: base + n for n in ("sentinel-2.2.0.tar.gz", "SHA256SUMS")}
        open(os.path.join(self.destino, "version"), "w").write("2.1.0"); os.symlink("version", os.path.join(self.destino, "enlace")); os.chmod(os.path.join(self.destino, "version"), 0o640)

        def instalador(cmd, **k):                           # install.sh: cambia el contenido de la carpeta y el monitor arranca (o no) con lo nuevo
            open(os.path.join(self.destino, "version"), "w").write("2.2.0")
            self.sis.corriendo, self.sis.activo = ("2.2.0", True) if nueva_arranca else (None, False)
            return mock.Mock(returncode=0, stdout="", stderr="")
        corre = self.sis.run
        if not vuelta_ok:
            corre = lambda cmd, t=20: (1, "no") if cmd[:2] == ["systemctl", "start"] else self.sis.run(cmd, t)
        with mock.patch.object(update, "_get", side_effect=lambda url, t=8, limit=0: sums.encode() if url.endswith("SHA256SUMS") else tgz), mock.patch.object(update.shutil, "which", return_value=None), \
             mock.patch.object(subprocess, "run", side_effect=instalador), mock.patch.object(update, "_monitor_activo", return_value=True):
            return update.install(self.e.cfg, log=lambda *a: None, run=corre, dormir=self.sis.dormir, reloj=self.sis.reloj)

    def test_tarball_arranca_bien_y_borra_la_copia(self):
        ok, msg = self.instalar_tarball(); self.assertTrue(ok, msg)
        self.assertFalse(os.path.exists(self.destino + ".anterior")); self.assertEqual(open(os.path.join(self.destino, "version")).read(), "2.2.0")

    def test_tarball_no_arranca_vuelve_a_la_copia_conservando_permisos_y_enlaces(self):
        ok, msg = self.instalar_tarball(nueva_arranca=False)
        self.assertFalse(ok, msg); self.assertIn("se volvió a la 2.1.0", msg); self.assertEqual(update.ultimo()["vuelta_atras"], "hecha")
        self.assertEqual(open(os.path.join(self.destino, "version")).read(), "2.1.0")
        self.assertEqual(os.stat(os.path.join(self.destino, "version")).st_mode & 0o777, 0o640); self.assertTrue(os.path.islink(os.path.join(self.destino, "enlace")))
        for sufijo in (".anterior", ".fallida"):
            self.assertFalse(os.path.exists(self.destino + sufijo))
        ordenes = [c[:2] for c in self.sis.ordenes]
        self.assertLess(ordenes.index(["systemctl", "stop"]), ordenes.index(["systemctl", "start"]))             # parar, cambiar, arrancar
        self.assertIn([os.path.join(self.destino, "bin", "sentinel"), "baseline", "accept", self.destino], self.sis.ordenes)

    def test_tarball_la_vuelta_falla_si_el_monitor_no_se_puede_iniciar(self):
        ok, msg = self.instalar_tarball(nueva_arranca=False, vuelta_ok=False)
        self.assertFalse(ok); self.assertEqual(update.ultimo()["vuelta_atras"], "fallida"); self.assertEqual(self.avisos()[-1]["sev"], "critical")


class CaminoDeVueltaTests(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.e.cfg.set("update", "require_signature", "no")
        self.prefix = f"https://github.com/{REPO}/releases/download/"

    def test_guardar_paquete_deja_solo_el_ultimo_con_permisos_cerrados(self):
        for v in ("2.1.0", "2.2.0"):
            p = os.path.join(self.e.dir, f"x{v}.deb"); open(p, "w").write(v); update.guardar_paquete(p, v)
        d = update.carpeta_paquetes()
        self.assertEqual(os.listdir(d), ["sentinel_2.2.0_all.deb"]); self.assertEqual(os.stat(d).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(update.paquete_guardado("2.2.0")).st_mode & 0o777, 0o600); self.assertIsNone(update.paquete_guardado("2.1.0"))

    def test_deb_usa_la_copia_guardada(self):
        p = os.path.join(self.e.dir, "a.deb"); open(p, "w").write("x"); update.guardar_paquete(p, "2.1.0")
        with mock.patch.object(update, "_descargar_verificado", side_effect=AssertionError("no debe bajar nada")):
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", True, self.prefix, self.e.dir)
        self.assertEqual(camino["tipo"], "deb"); self.assertTrue(camino["deb"].endswith("sentinel_2.1.0_all.deb"))

    def test_deb_sin_copia_baja_la_publicacion_anterior_verificada(self):
        with mock.patch.object(update, "_descargar_verificado", return_value=("/tmp/x.deb", "")) as d:
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", True, self.prefix, self.e.dir)
        self.assertEqual(camino, {"tipo": "deb", "deb": "/tmp/x.deb"})
        urls = d.call_args[0][1]; self.assertEqual(urls["SHA256SUMS.asc"], self.prefix + "v2.1.0/SHA256SUMS.asc"); self.assertEqual(d.call_args[0][3], "sentinel_2.1.0_all.deb")

    def test_deb_sin_copia_y_sin_poder_bajarla_no_hay_camino(self):
        with mock.patch.object(update, "_get", side_effect=urllib.error.URLError("sin red")):
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", True, self.prefix, self.e.dir, log=lambda *a: None)
        self.assertIsNone(camino); self.assertIn("2.1.0", why)
        with mock.patch.object(update, "_descargar_verificado", return_value=(None, "La huella SHA-256 NO coincide")):
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", True, self.prefix, self.e.dir, log=lambda *a: None)
        self.assertIsNone(camino); self.assertIn("huella", why)

    def test_carpeta_copia_con_permisos_y_enlaces_y_falla_con_gracia(self):
        dest = os.path.join(self.e.dir, "opt", "sentinel"); os.makedirs(dest)
        open(os.path.join(dest, "a"), "w").write("x"); os.chmod(os.path.join(dest, "a"), 0o750); os.symlink("a", os.path.join(dest, "l"))
        with mock.patch.object(update, "DESTINO", dest):
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", False, self.prefix, self.e.dir)
            self.assertEqual(camino, {"tipo": "carpeta", "copia": dest + ".anterior"})
            self.assertEqual(os.stat(os.path.join(dest + ".anterior", "a")).st_mode & 0o777, 0o750); self.assertTrue(os.path.islink(os.path.join(dest + ".anterior", "l")))
            camino, why = update.preparar_vuelta(self.e.cfg, "2.1.0", False, self.prefix, self.e.dir, run=lambda c, t=0: (1, "disco lleno"))
            self.assertIsNone(camino); self.assertIn("disco lleno", why); self.assertFalse(os.path.exists(dest + ".anterior"))

    @mock.patch.object(update.plataforma, "ES_MAC", False)         # FalsoSistema contesta como systemctl: el camino de Linux, también en la CI de Mac
    def test_esperar_arranque_exige_servicio_activo_version_y_latido_reciente(self):
        sis = FalsoSistema(corriendo="2.1.0")
        sis.latido()
        ok, why = update.esperar_arranque("2.2.0", 1000.0, sis.run, sis.dormir, sis.reloj)       # el latido es de la versión vieja: tras 180 s, no arrancó
        self.assertFalse(ok); self.assertIn("2.1.0", why); self.assertGreaterEqual(sis.t, 1180.0)
        sis = FalsoSistema(corriendo="2.2.0", activo=False)
        ok, why = update.esperar_arranque("2.2.0", 1000.0, sis.run, sis.dormir, sis.reloj); self.assertFalse(ok); self.assertIn("no está activo", why)
        sis = FalsoSistema(corriendo="2.2.0"); sis.latido(); sis.t = 1010.0                      # un latido anterior al inicio de la instalación no vale
        self.assertFalse(update.esperar_arranque("2.2.0", 1005.0, sis.run, sis.dormir, sis.reloj, tope=0)[0])
        self.assertTrue(update.esperar_arranque("2.2.0", 1005.0, sis.run, sis.dormir, sis.reloj)[0])


class AvisoTests(unittest.TestCase):
    """Las actualizaciones automáticas que fallan avisan una sola vez por (versión, etapa); las manuales solo si hubo vuelta atrás."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)

    def fallo(self, etapa, auto=True, vuelta=None, hacia="2.2.0", ok=False, motivo="algo salió mal"):
        update._registrar(self.e.cfg, {"desde": "2.1.0", "hacia": hacia, "etapa": etapa, "vuelta_atras": vuelta}, ok, motivo, auto)

    def avisos(self):
        return [ev for ev in core.read_events(0) if ev["source"] == "update" and ev["kind"] == "fallo"]

    def test_gravedad_por_etapa(self):
        esperado = {"descarga": "low", "clave": "medium", "firma": "high", "huella": "high", "paquete": "high", "comprobacion": "high", "instalacion": "high", "arranque": "high"}
        for etapa, sev in esperado.items():
            self.fallo(etapa, hacia="2.2." + etapa)
            self.assertEqual(self.avisos()[-1]["sev"], sev, etapa)
        self.assertEqual(len(self.avisos()), len(esperado))

    def test_texto_de_firma_huella_y_paquete_dice_que_no_se_instalo_nada(self):
        for etapa in ("firma", "huella", "paquete"):
            self.fallo(etapa, hacia="3." + etapa); m = self.avisos()[-1]["msg"]
            self.assertIn("No se instaló nada", m, etapa); self.assertIn("alterada", m, etapa)

    def test_una_sola_vez_por_version_y_etapa(self):
        self.fallo("huella"); self.fallo("huella"); self.assertEqual(len(self.avisos()), 1)
        self.fallo("descarga"); self.assertEqual(len(self.avisos()), 2)               # otra etapa de la misma versión: aviso nuevo
        self.fallo("descarga", hacia="2.3.0"); self.assertEqual(len(self.avisos()), 3)  # otra versión: aviso nuevo

    def test_un_exito_deja_limpio_el_registro(self):
        self.fallo("descarga"); self.fallo("listo", ok=True, motivo="listo"); self.fallo("descarga")
        self.assertEqual(len(self.avisos()), 2)

    def test_manual_se_registra_pero_no_avisa(self):
        self.fallo("huella", auto=False)
        self.assertEqual(self.avisos(), []); self.assertEqual(update.ultimo()["etapa"], "huella")

    def test_vuelta_atras_hecha_es_high_y_avisa_siempre(self):
        self.fallo("arranque", auto=False, vuelta="hecha", motivo="La 2.2.0 no arrancó; se volvió a la 2.1.0.")
        a = self.avisos(); self.assertEqual((len(a), a[0]["sev"]), (1, "high")); self.assertIn("volvió", a[0]["msg"])
        self.fallo("arranque", auto=True, vuelta="hecha"); self.assertEqual(len(self.avisos()), 2)

    def test_vuelta_atras_fallida_es_critica(self):
        self.fallo("vuelta_atras", auto=True, vuelta="fallida", motivo="no hay copia")
        a = self.avisos(); self.assertEqual(a[0]["sev"], "critical"); self.assertIn("detenido", a[0]["msg"])
        self.fallo("vuelta_atras", auto=False, vuelta="fallida"); self.assertEqual(self.avisos()[-1]["sev"], "critical")

    def test_errores_de_red_al_consultar_no_avisan(self):
        with mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value={"error": "sin_conexion", "current": "2.1.0", "available": False}):
            ok, _ = update.install(self.e.cfg, automatica=True)
        self.assertFalse(ok); self.assertEqual(self.avisos(), []); self.assertIsNone(update.ultimo())

    def test_automatica_que_falla_avisa_de_punta_a_punta(self):
        info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True, "asset_urls": update.parse_release(release(), REPO)["assets"], "error": None}
        clave = os.path.join(self.e.dir, "clave.asc"); open(clave, "w").write("x")
        with mock.patch.dict(os.environ, {"SENTINEL_RELEASE_KEY": clave, "SNAP": ""}), mock.patch.object(update.plataforma, "ES_MAC", False), mock.patch.object(core, "is_root", return_value=True), \
             mock.patch.object(update, "check", return_value=info), mock.patch.object(update, "_get", return_value=b"x"), mock.patch.object(update.shutil, "which", return_value=None), \
             mock.patch.object(update, "origen", return_value="tarball"):
            ok, _ = update.automatica(self.e.cfg, log=lambda *a: None)
        self.assertFalse(ok); self.assertEqual(update.ultimo()["automatica"], True); self.assertEqual(len(self.avisos()), 1)


class OrigenRespetadoTests(unittest.TestCase):
    """La actualización usa el mismo formato con que se instaló, aunque el equipo tenga dpkg y apt."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.e.cfg.set("update", "require_signature", "no")

    def instalar(self, origen, publica, tiene_dpkg=True, es_mac=False):
        """`publica`: qué trae la publicación: «deb», «tarball» o ambos."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for nombre in ("install.sh", "install-mac.sh"):
                info = tarfile.TarInfo("sentinel-2.2.0/" + nombre); info.size = 2; info.mode = 0o755; t.addfile(info, io.BytesIO(b"#!"))
        tgz = buf.getvalue()
        nombres = {"deb": "sentinel_2.2.0_all.deb", "tarball": "sentinel-2.2.0.tar.gz"}
        urls = {n: BASE + n for n in [nombres[k] for k in publica] + ["SHA256SUMS"]}
        contenido = {nombres["deb"]: DEB, nombres["tarball"]: tgz}
        sums = "".join(hashlib.sha256(contenido[n]).hexdigest() + "  " + n + "\n" for n in contenido)
        info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True, "asset_urls": urls}
        get = lambda url, t=8, limit=0: sums.encode() if url.endswith("SHA256SUMS") else contenido[url.rsplit("/", 1)[1]]
        correr = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        with mock.patch.object(update, "origen", return_value=origen), mock.patch.object(update.plataforma, "ES_MAC", es_mac), mock.patch.object(core, "is_root", return_value=True), \
             mock.patch.object(update, "check", return_value=info), mock.patch.object(update, "_get", side_effect=get), \
             mock.patch.object(update.shutil, "which", side_effect=lambda n: f"/usr/bin/{n}" if tiene_dpkg else None), \
             mock.patch.object(core, "run", return_value=(0, "Package: sentinel\nVersion: 2.2.0\n")), mock.patch.object(subprocess, "run", correr), \
             mock.patch.object(update, "comprobar_codigo", return_value=(True, "")), mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None):
            return update.install(self.e.cfg, log=lambda *a: None), correr

    def test_deb_usa_solo_el_deb(self):
        (ok, msg), correr = self.instalar("deb", ["deb", "tarball"]); self.assertTrue(ok, msg)
        self.assertEqual(correr.call_args[0][0][0], "apt-get"); self.assertIn("--no-install-recommends", correr.call_args[0][0])

    def test_deb_sin_deb_en_la_publicacion_falla_en_el_paquete_y_no_usa_el_tarball(self):
        (ok, msg), correr = self.instalar("deb", ["tarball"])
        self.assertFalse(ok); self.assertIn(".deb", msg); self.assertIn("No se instaló nada", msg); correr.assert_not_called()
        r = update.ultimo(); self.assertEqual((r["ok"], r["etapa"]), (False, "paquete")); self.assertIn("sentinel_2.2.0_all.deb", r["motivo"])

    def test_deb_sin_apt_falla_en_el_paquete(self):
        (ok, msg), correr = self.instalar("deb", ["deb", "tarball"], tiene_dpkg=False)
        self.assertFalse(ok); self.assertIn("apt-get", msg); correr.assert_not_called(); self.assertEqual(update.ultimo()["etapa"], "paquete")

    def test_tarball_y_git_usan_el_tarball_sin_dependencias_aunque_haya_dpkg(self):
        for o in ("tarball", "git"):
            (ok, msg), correr = self.instalar(o, ["deb", "tarball"]); self.assertTrue(ok, (o, msg))
            cmd = correr.call_args[0][0]
            self.assertTrue(cmd[0].endswith("install.sh")); self.assertEqual(cmd[1:], ["--sin-limpiar", "--sin-dependencias"])
            self.assertEqual(correr.call_count, 1)

    def test_tarball_sin_tarball_en_la_publicacion_no_usa_el_deb(self):
        (ok, msg), correr = self.instalar("tarball", ["deb"])
        self.assertFalse(ok); self.assertIn("no trae los archivos esperados", msg); correr.assert_not_called()

    def test_mac_usa_el_instalador_de_mac(self):
        (ok, msg), correr = self.instalar("mac", ["tarball"], tiene_dpkg=False, es_mac=True); self.assertTrue(ok, msg)
        cmd = correr.call_args[0][0]; self.assertEqual(len(cmd), 1); self.assertTrue(cmd[0].endswith("install-mac.sh"))

    def test_snap_no_hace_nada_y_lo_dice(self):
        (ok, msg), correr = self.instalar("snap", ["deb", "tarball"])
        self.assertTrue(ok); self.assertIn("Snap", msg); self.assertIn("tienda", msg); correr.assert_not_called(); self.assertIsNone(update.ultimo())


class InstallMacTests(unittest.TestCase):
    """En macOS no hay .deb: se baja el paquete comprimido, se verifica y se ejecuta su instalador de Mac."""

    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        p = mock.patch.object(update, "origen", return_value="mac"); p.start(); self.addCleanup(p.stop)

    def instalar(self, archivos, prueba=(True, "")):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for nombre in archivos:
                info = tarfile.TarInfo("sentinel-2.2.0/" + nombre); info.size = 2; info.mode = 0o755
                t.addfile(info, io.BytesIO(b"#!"))
        tgz = buf.getvalue()
        base = f"https://github.com/{REPO}/releases/download/v2.2.0/"
        info = {"current": "2.1.0", "latest": "2.2.0", "available": True, "enabled": True,
                "asset_urls": {n: base + n for n in ("sentinel-2.2.0.tar.gz", "SHA256SUMS")}}
        sums = hashlib.sha256(tgz).hexdigest() + "  sentinel-2.2.0.tar.gz\n"
        get = lambda url, t=8, limit=0: sums.encode() if url.endswith("SHA256SUMS") else tgz
        correr = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
        self.e.cfg.set("update", "require_signature", "no")
        with mock.patch.object(update.plataforma, "ES_MAC", True), mock.patch.object(core, "is_root", return_value=True), mock.patch.object(update, "check", return_value=info), \
             mock.patch.object(update, "_get", side_effect=get), mock.patch.object(update.shutil, "which", return_value=None), mock.patch.object(subprocess, "run", correr), \
             mock.patch.object(update, "comprobar_codigo", return_value=prueba) as self.prueba, mock.patch.object(update, "preparar_vuelta", return_value=(None, "")), mock.patch.object(update, "_monitor_activo", return_value=None):
            return update.install(self.e.cfg, log=lambda *a: None), correr

    def test_usa_el_instalador_de_mac(self):
        (ok, msg), correr = self.instalar(["install.sh", "install-mac.sh"])
        self.assertTrue(ok, msg)
        cmd = correr.call_args[0][0]
        self.assertEqual(len(cmd), 1); self.assertTrue(cmd[0].endswith("install-mac.sh"))

    def test_el_codigo_del_tarball_se_prueba_antes_y_si_falla_no_corre_el_instalador(self):
        (ok, msg), correr = self.instalar(["install.sh", "install-mac.sh"], prueba=(False, "La versión 2.2.0 no funciona con el Python 3.9 de este equipo."))
        self.assertFalse(ok); self.assertIn("Python 3.9", msg); correr.assert_not_called(); self.assertEqual(update.ultimo()["etapa"], "comprobacion")
        self.assertTrue(self.prueba.call_args[0][0].endswith("sentinel-2.2.0"))

    def test_una_publicacion_sin_instalador_de_mac_no_ejecuta_el_de_linux(self):
        (ok, msg), correr = self.instalar(["install.sh"])
        self.assertFalse(ok); self.assertIn("macOS", msg); correr.assert_not_called()


class UiUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = Env(); os.environ["XDG_CONFIG_HOME"] = os.path.join(cls.e.dir, "cfg"); cls.token = ui.load_token()
        cls.srv = ui.Server(0, cls.token, ui.Data(cls.e.cfg)); cls.srv.restart_enabled = False; cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close(); cls.e.close()

    def call(self, method, path, body=None, cookie=True):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Host": f"127.0.0.1:{self.port}", "Content-Type": "application/json"}
        if cookie:
            h["Cookie"] = f"sentinel_t={self.srv.sesion}"
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse(); raw = r.read()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, raw

    def test_api_de_actualizacion(self):
        core.atomic_write_json(update.cache_path(), {"current": core.VERSION, "latest": "9.0.0", "available": True, "notes": "Novedades", "checked_at": core.now(), "enabled": True}, 0o644)
        st, d = self.call("GET", "/api/update")
        self.assertEqual(st, 200); self.assertEqual((d["available"], d["latest"], d["current"]), (True, "9.0.0", core.VERSION)); self.assertEqual(self.call("GET", "/api/update", cookie=False)[0], 403)
        core.atomic_write_json(update.cache_path(), {"current": core.VERSION, "latest": core.VERSION, "available": True, "checked_at": core.now()}, 0o644)
        self.assertFalse(self.call("GET", "/api/update")[1]["available"])      # igual o menor que la actual: nunca se ofrece

    def test_api_incluye_el_ultimo_intento(self):
        os.path.exists(update.ultimo_path()) and os.remove(update.ultimo_path())
        self.assertIsNone(self.call("GET", "/api/update")[1]["ultimo_intento"])
        core.atomic_write_json(update.ultimo_path(), {"ts": core.now(), "desde": "1.0.0", "hacia": "9.0.0", "ok": False, "etapa": "huella", "motivo": "no coincide", "automatica": True, "vuelta_atras": None}, 0o644)
        u = self.call("GET", "/api/update")[1]["ultimo_intento"]
        self.assertEqual((u["etapa"], u["ok"]), ("huella", False)); self.assertIn("huella", u["resumen"])
        self.assertIn("upd-last", self.call("GET", "/")[1].decode()); self.assertIn("ultimo_intento", self.call("GET", "/static/app.js")[1].decode())

    def test_accion_actualizar(self):
        self.assertEqual(ui.build_action({"name": "update"}), ["update", "--instalar"])
        with mock.patch.object(ui, "run_action", return_value={"ok": True, "out": "listo"}), mock.patch.object(ui.Server, "schedule_restart") as sr:
            self.assertTrue(self.call("POST", "/api/action", {"name": "update"})[1]["ok"]); self.assertTrue(sr.called)
        with mock.patch.object(ui, "run_action", return_value={"ok": False, "out": "falló"}), mock.patch.object(ui.Server, "schedule_restart") as sr:
            self.call("POST", "/api/action", {"name": "update"}); self.assertFalse(sr.called)         # si falla, el panel no se reinicia
        self.assertEqual(self.call("POST", "/api/action", {"name": "update"}, cookie=False)[0], 403)

    def test_el_panel_tiene_el_aviso(self):
        js = self.call("GET", "/static/app.js")[1].decode(); html = self.call("GET", "/")[1].decode()
        for frag in ("loadUpdate", "doUpdate", "/api/update", "sentinel-upd-later"):
            self.assertIn(frag, js)
        for frag in ('id="upd"', 'id="upd-go"', 'id="busy"'):
            self.assertIn(frag, html)


class AutomaticaTests(unittest.TestCase):
    def setUp(self):
        from helpers import Env
        self.env = Env()
        self.addCleanup(self.env.close)
        self.clave = os.path.join(self.env.dir, "clave.asc")
        self.hechos = []
        from sentinel import plataforma
        p = mock.patch.object(plataforma, "ES_MAC", False)          # prueban el comportamiento de Linux, también en la CI de Mac
        p.start(); self.addCleanup(p.stop)

    def _correr(self, extra="", clave=True, disponible=True):
        from sentinel import core, update
        if clave:
            open(self.clave, "w").write("x")
        cfg = core.load_config()
        cfg.read_string(extra or "[update]\n")
        with mock.patch.dict(os.environ, {"SENTINEL_RELEASE_KEY": self.clave, "SNAP": ""}), \
             mock.patch.object(update, "check", lambda *a, **k: {"current": "1.0.0", "available": disponible, "error": None}), \
             mock.patch.object(update, "install", lambda c, log=print, automatica=False: (self.hechos.append(c.get("update", "require_signature")) or (True, "Sentinel actualizado a la versión 9.9.9."))):
            return update.automatica(cfg)

    def test_instala_sola_exigiendo_la_firma(self):
        self.assertTrue(self._correr()[0])
        self.assertEqual(self.hechos, ["yes"])

    def test_en_mac_no_se_instala_sola(self):
        from sentinel import plataforma
        with mock.patch.object(plataforma, "ES_MAC", True):
            ok, msg = self._correr()
        self.assertTrue(ok); self.assertIn("macOS", msg); self.assertEqual(self.hechos, [])

    def test_apagada_sin_clave_o_sin_novedad_no_instala(self):
        self._correr("[update]\nauto = no\n"); self._correr("[update]\ncheck = no\n"); self._correr(disponible=False)
        os.path.exists(self.clave) and os.remove(self.clave)
        ok, msg = self._correr(clave=False)
        self.assertFalse(ok); self.assertIn("reinstala", msg)
        self.assertEqual(self.hechos, [])


if __name__ == "__main__":
    unittest.main()
