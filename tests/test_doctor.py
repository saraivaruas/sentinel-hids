"""`sentinel doctor`: solo lectura, con rutas y comandos inyectados (carpetas temporales; nada de dpkg, apt, systemctl, snap ni launchctl de verdad)."""
import contextlib
import io
import json
import os
import shutil
import sys
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import cli, doctor, update

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLAVE_REAL = os.path.join(ROOT, "packaging", "release-key.asc")
AHORA = 1_800_000_000                    # las claves de publicación caducan en 2029 y 2030
CADUCA_UNA, CADUCA_OTRA = 1889276527, 1891095976


class FalsoEquipo:
    """Contesta como dpkg-query, snap, systemctl, launchctl y pgrep, y anota lo que le piden."""

    def __init__(self):
        self.dpkg = self.snap = self.pgrep = False
        self.activos = {"sentinel-monitor": "active", "sentinel-update.timer": "active", "sentinel-update": "inactive"}
        self.ordenes = []

    def run(self, cmd, timeout=20):
        self.ordenes.append(list(cmd))
        if cmd[0] == "dpkg-query":
            return (0, "sentinel: /opt/sentinel/bin/sentinel") if self.dpkg else (1, "dpkg-query: no se encontró ningún paquete")
        if cmd[:2] == ["snap", "list"]:
            return (0, "sentinel") if self.snap else (1, "error: no such snap")
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, self.activos.get(cmd[2], "inactive") + "\n"
        if cmd[0] == "pgrep":
            return (0, "1234") if self.pgrep else (1, "")
        if cmd[0] == "launchctl":
            return 0, "state = running"
        return 0, ""


class Base(unittest.TestCase):
    def setUp(self):
        viejo = os.umask(0o022); self.addCleanup(os.umask, viejo)       # como lo deja un instalador: sin escritura para el grupo (algunos usuarios tienen 002)
        self.e = Env(); self.addCleanup(self.e.close)
        self.raiz = os.path.join(self.e.dir, "raiz")
        r = lambda *p: os.path.join(self.raiz, *p)
        for d in (r("opt", "sentinel", "bin"), r("etc", "systemd", "system"), r("lib", "systemd", "system"), r("usr", "local", "bin"), r("etc", "apt", "keyrings"), r("etc", "apt", "sources.list.d"), r("usr", "share", "keyrings")):
            os.makedirs(d)
        self.eq = FalsoEquipo()                                   # «root» es quien corre las pruebas, con el grupo de la carpeta (en macOS lo nuevo hereda el de su carpeta)
        self.clave = r("opt", "sentinel", "release-key.asc"); shutil.copyfile(CLAVE_REAL, self.clave)
        self.ctx = doctor.Ctx(destino=r("opt", "sentinel"), enlace_local=r("usr", "local", "bin", "sentinel"), etc_systemd=r("etc", "systemd", "system"), lib_systemd=r("lib", "systemd", "system"),
                              apt_lista=r("etc", "apt", "sources.list.d", "sentinel.list"), apt_keyrings=r("etc", "apt", "keyrings"), llavero_paquete=r("usr", "share", "keyrings", "sentinel.gpg"),
                              clave=self.clave, run=self.eq.run, es_mac=False, es_root=True, uid_root=os.getuid(), gid_root=os.stat(self.raiz).st_gid, raiz=self.raiz, ahora=AHORA)
        self.origen("tarball"); self.latido(5)
        for p in (mock.patch.object(update.plataforma, "ES_MAC", False), mock.patch.dict(os.environ, {"SNAP": ""})):
            p.start(); self.addCleanup(p.stop)

    def origen(self, texto):
        with open(os.path.join(self.ctx.destino, "origen"), "w") as f:
            f.write(texto + "\n")

    def latido(self, hace):
        core.atomic_write_json(os.path.join(core.state_dir(), "heartbeat.json"), {"epoch": AHORA - hace, "pid": 1, "version": core.VERSION}, 0o644)

    def revisar(self):
        return doctor.revisar(self.e.cfg, self.ctx)

    def por_id(self, r):
        return {c["id"]: c for c in r["checks"]}

    def escribir(self, ruta, texto="x"):
        with open(ruta, "w") as f:
            f.write(texto)
        return ruta


class SanoTests(Base):
    def test_todo_bien_sale_con_0(self):
        r = self.revisar()
        self.assertEqual([c["estado"] for c in r["checks"] if c["estado"] != "ok"], [])
        self.assertEqual(r["salida"], 0); self.assertEqual(r["resumen"]["reparables"], 0); self.assertEqual(r["origen"], "tarball")
        self.assertEqual({"origen", "mezcla", "programa", "clave", "act_config", "act_timer", "act_consulta", "act_ultimo", "monitor"}, set(self.por_id(r)))

    def test_es_solo_lectura(self):
        def foto():
            return sorted((os.path.join(d, n), os.lstat(os.path.join(d, n)).st_mtime_ns) for d, _, fs in os.walk(self.e.dir) for n in fs if "state" not in d)
        self.escribir(self.ctx.enlace_local + ".nuevo"); os.makedirs(self.ctx.destino + ".nuevo")
        self.eq.dpkg = True; os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        antes = foto(); self.revisar(); self.assertEqual(foto(), antes)
        self.assertTrue(os.path.islink(self.ctx.enlace_local)); self.assertTrue(os.path.isdir(self.ctx.destino + ".nuevo"))
        for o in self.eq.ordenes:
            self.assertIn(o[0], ("dpkg-query", "snap", "systemctl", "pgrep", "getfacl")); self.assertNotIn(o[1:2], (["daemon-reload"], ["restart"], ["start"], ["stop"]))


class OrigenTests(Base):
    def test_el_archivo_contradice_lo_que_se_ve(self):
        self.eq.dpkg = True
        c = self.por_id(self.revisar())["origen"]
        self.assertEqual(c["estado"], "aviso"); self.assertIn("mezclada", c["texto"]); self.assertIn("tarball", c["texto"]); self.assertFalse(c["reparable"]); self.assertIn("apt install", c["arreglo"])
        self.origen("deb"); self.eq.dpkg = False
        c = self.por_id(self.revisar())["origen"]
        self.assertEqual(c["estado"], "aviso"); self.assertIn("dpkg no reconoce", c["texto"])

    def test_coherente_es_ok_y_dice_de_donde(self):
        self.origen("deb"); self.eq.dpkg = True
        c = self.por_id(self.revisar())["origen"]; self.assertEqual(c["estado"], "ok"); self.assertIn("paquete .deb", c["texto"]); self.assertIn(core.VERSION, c["texto"])

    def test_sin_archivo_se_deduce_y_no_es_problema(self):
        os.remove(os.path.join(self.ctx.destino, "origen")); self.eq.dpkg = True
        r = self.revisar(); c = self.por_id(r)["origen"]
        self.assertEqual((c["estado"], r["origen"]), ("ok", "deb")); self.assertIn("anterior a la anotación", c["texto"])


class MezclaTests(Base):
    def test_enlace_de_install_sh_junto_al_deb_es_reparable(self):
        self.origen("deb"); self.eq.dpkg = True
        os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        r = self.revisar(); c = self.por_id(r)["mezcla_enlace"]
        self.assertEqual(c["estado"], "aviso"); self.assertTrue(c["reparable"]); self.assertEqual(c["reparar"]["rutas"], [self.ctx.enlace_local]); self.assertEqual(r["resumen"]["reparables"], 1); self.assertEqual(r["salida"], 1)

    def test_algo_que_no_es_el_enlace_se_avisa_pero_no_se_repara(self):
        self.origen("deb"); self.eq.dpkg = True
        self.escribir(self.ctx.enlace_local)
        c = self.por_id(self.revisar())["mezcla_enlace"]; self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"])
        os.remove(self.ctx.enlace_local); os.symlink("/otro/sitio", self.ctx.enlace_local)
        self.assertFalse(self.por_id(self.revisar())["mezcla_enlace"]["reparable"])

    def test_sin_el_deb_el_enlace_es_lo_normal(self):
        os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        self.assertNotIn("mezcla_enlace", self.por_id(self.revisar()))

    def test_copias_de_unidades_que_tapan_las_del_paquete(self):
        self.origen("deb"); self.eq.dpkg = True
        etc, lib = self.ctx.etc_systemd, self.ctx.lib_systemd
        for n in ("sentinel-monitor.service", "sentinel-scan.timer", "sentinel-otra.service", "sentinel-ajena.service", "sentinel-enlace.service"):
            self.escribir(os.path.join(lib, n), "[Unit]\nDescription=Sentinel\n")
        self.escribir(os.path.join(etc, "sentinel-monitor.service"), "[Unit]\nDescription=Sentinel monitor\n")
        self.escribir(os.path.join(etc, "sentinel-scan.timer"), "[Timer]\n# Sentinel\n")
        self.escribir(os.path.join(etc, "sentinel-ajena.service"), "[Unit]\nDescription=otra cosa\n")           # no es de Sentinel
        self.escribir(os.path.join(etc, "sentinel-sola.service"), "Sentinel")                                       # el paquete no trae una igual: no tapa nada
        os.symlink(os.path.join(lib, "sentinel-enlace.service"), os.path.join(etc, "sentinel-enlace.service"))       # un enlace (systemctl enable) no es una copia
        c = self.por_id(self.revisar())["mezcla_unidades"]
        self.assertEqual(c["estado"], "aviso"); self.assertTrue(c["reparable"])
        self.assertEqual(sorted(os.path.basename(x) for x in c["reparar"]["rutas"]), ["sentinel-monitor.service", "sentinel-scan.timer"])

    def test_snap_junto_a_otra_forma_se_avisa_sin_reparar(self):
        self.eq.snap = True
        r = self.revisar(); c = self.por_id(r)["mezcla_snap"]
        self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"]); self.assertIn("snap remove sentinel", c["arreglo"]); self.assertEqual(r["resumen"]["reparables"], 0)
        os.remove(os.path.join(self.ctx.destino, "origen"))                      # sin otra forma instalada, el Snap solo es normal
        self.assertNotIn("mezcla_snap", self.por_id(self.revisar()))

    def test_carpetas_sobrantes_son_reparables_si_no_hay_actualizacion(self):
        for s in (".nuevo", ".viejo", ".fallida", ".anterior"):
            os.makedirs(self.ctx.destino + s)
        c = self.por_id(self.revisar())["carpetas"]
        self.assertEqual(c["estado"], "aviso"); self.assertTrue(c["reparable"]); self.assertEqual(len(c["reparar"]["rutas"]), 4)

    def test_con_una_actualizacion_en_curso_no_se_tocan(self):
        os.makedirs(self.ctx.destino + ".nuevo")
        self.eq.activos["sentinel-update"] = "active"
        c = self.por_id(self.revisar())["carpetas"]; self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"]); self.assertIn("en marcha", c["texto"])
        self.eq.activos["sentinel-update"] = "inactive"; self.eq.pgrep = True                    # una «sentinel update --instalar» a mano
        self.assertFalse(self.por_id(self.revisar())["carpetas"]["reparable"])

    def test_si_la_instalacion_no_esta_sana_no_se_ofrecen_borrar(self):
        """Tras una vuelta atrás fallida, /opt/sentinel.anterior puede ser la única copia buena: no se borra sola."""
        os.makedirs(self.ctx.destino + ".anterior")
        casos = (("monitor parado", lambda: self.eq.activos.update({"sentinel-monitor": "inactive"}), "no está funcionando"),
                 ("latido viejo", lambda: self.latido(doctor.LATIDO_MAX), "no está funcionando"),
                 ("otra versión", lambda: core.atomic_write_json(os.path.join(core.state_dir(), "heartbeat.json"), {"epoch": AHORA - 5, "pid": 1, "version": "0.0.1"}, 0o644), "0.0.1"),
                 ("vuelta atrás fallida", lambda: update._registrar(self.e.cfg, {"desde": "2.1.0", "hacia": "2.2.0", "etapa": "arranque", "vuelta_atras": "fallida"}, False, "no arrancó", False),
                  "no pudo volver"))
        for nombre, romper, motivo in casos:
            with self.subTest(nombre):
                romper()
                c = self.por_id(self.revisar())["carpetas"]
                self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"], nombre); self.assertIn("No se borran solas", c["texto"]); self.assertIn(motivo, c["texto"])
                self.eq.activos["sentinel-monitor"] = "active"; self.latido(5)
                with contextlib.suppress(FileNotFoundError):
                    os.remove(os.path.join(core.state_dir(), "update_ultimo.json"))
        self.assertTrue(self.por_id(self.revisar())["carpetas"]["reparable"])                    # sana otra vez: sí

    def test_en_mac_solo_se_miran_las_carpetas_y_el_proceso(self):
        self.ctx.es_mac = True; os.makedirs(self.ctx.destino + ".anterior")
        self.eq.dpkg = True; os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        with mock.patch.object(update.plataforma, "ES_MAC", True):
            r = self.revisar()
        ids = set(self.por_id(r))
        self.assertTrue({"carpetas"} <= ids); self.assertFalse(ids & {"mezcla_enlace", "mezcla_unidades", "mezcla_snap", "clave_apt", "act_timer"})
        self.assertTrue(self.por_id(r)["carpetas"]["reparable"]); self.assertEqual(self.por_id(r)["monitor"]["estado"], "ok")
        self.assertNotIn("dpkg-query", [o[0] for o in self.eq.ordenes]); self.assertNotIn("snap", [o[0] for o in self.eq.ordenes])
        self.eq.pgrep = True
        with mock.patch.object(update.plataforma, "ES_MAC", True):
            self.assertFalse(self.por_id(self.revisar())["carpetas"]["reparable"])


class ClaveTests(Base):
    def test_falta_la_clave_es_un_fallo(self):
        os.remove(self.clave)
        r = self.revisar(); c = self.por_id(r)["clave"]
        self.assertEqual(c["estado"], "fallo"); self.assertIn("Falta", c["texto"]); self.assertIn("Reinstala", c["arreglo"]); self.assertEqual(r["salida"], 1)

    def test_lista_cada_clave_con_huella_corta_y_caducidad(self):
        c = self.por_id(self.revisar())["clave"]
        self.assertEqual(c["estado"], "ok"); self.assertEqual(len(c["detalle"]), 2)
        self.assertRegex(c["detalle"][0], r"^clave [0-9A-F]{16}: vigente, caduca el 20\d\d-\d\d-\d\d$")
        self.assertIn("F25C02CD5C56C98D345D6BB9411C54B7B3EA279E"[-16:], c["detalle"][1])

    def test_todas_caducadas_es_un_fallo(self):
        self.ctx.ahora = CADUCA_OTRA + 86400
        c = self.por_id(self.revisar())["clave"]
        self.assertEqual(c["estado"], "fallo"); self.assertIn("caducada el", c["detalle"][0])

    def test_la_que_mas_dura_caduca_pronto_es_un_aviso(self):
        self.ctx.ahora = CADUCA_OTRA - 100 * 86400
        c = self.por_id(self.revisar())["clave"]
        self.assertEqual(c["estado"], "aviso"); self.assertIn("100 días", c["texto"])
        self.ctx.ahora = CADUCA_OTRA - 181 * 86400
        self.assertEqual(self.por_id(self.revisar())["clave"]["estado"], "ok")

    def test_una_caducada_y_la_otra_vigente_pero_cerca_de_caducar_es_aviso(self):
        self.ctx.ahora = CADUCA_UNA + 86400
        c = self.por_id(self.revisar())["clave"]; self.assertEqual(c["estado"], "aviso"); self.assertIn("caducada el", c["detalle"][0]); self.assertIn("vigente", c["detalle"][1])

    def test_revocadas(self):
        base = doctor.openpgp.claves(open(CLAVE_REAL, "rb").read())
        with mock.patch.object(doctor.openpgp, "claves", return_value=[dict(base[0], revocada=True), base[1]]):
            c = self.por_id(self.revisar())["clave"]
        self.assertEqual(c["estado"], "ok"); self.assertIn("revocada", c["detalle"][0])
        with mock.patch.object(doctor.openpgp, "claves", return_value=[dict(k, revocada=True) for k in base]):
            self.assertEqual(self.por_id(self.revisar())["clave"]["estado"], "fallo")

    def test_archivo_que_no_es_una_clave(self):
        self.escribir(self.clave, "esto no es una clave")
        self.assertEqual(self.por_id(self.revisar())["clave"]["estado"], "fallo")

    def test_sin_permiso_para_leerla_es_un_aviso(self):
        with mock.patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
            c = doctor._clave(self.ctx)
        self.assertEqual(c["estado"], "aviso"); self.assertIn("sudo", c["arreglo"])


class LlaveroAptTests(Base):
    def setUp(self):
        super().setUp()
        self.apt = os.path.join(self.ctx.apt_keyrings, "sentinel-archive-keyring.gpg")
        self.escribir(self.ctx.llavero_paquete, "claves nuevas")
        self.escribir(self.ctx.apt_lista, f"deb [signed-by={self.apt}] https://ejemplo.org/apt stable main\n")

    def test_sin_lista_o_signed_by_en_otro_sitio_no_hay_comprobacion(self):
        os.remove(self.ctx.apt_lista); self.assertNotIn("clave_apt", self.por_id(self.revisar()))
        self.escribir(self.ctx.apt_lista, "deb [signed-by=/usr/share/keyrings/otro.gpg] https://x stable main\n"); self.assertNotIn("clave_apt", self.por_id(self.revisar()))

    def test_igual_es_ok(self):
        self.escribir(self.apt, "claves nuevas")
        self.assertEqual(self.por_id(self.revisar())["clave_apt"]["estado"], "ok")

    def test_distinto_y_archivo_normal_de_root_es_reparable(self):
        self.escribir(self.apt, "claves viejas")
        c = self.por_id(self.revisar())["clave_apt"]
        self.assertEqual(c["estado"], "aviso"); self.assertTrue(c["reparable"]); self.assertEqual((c["reparar"]["rutas"], c["reparar"]["origen"]), ([self.apt], self.ctx.llavero_paquete))

    def test_con_cuidados_enlace_o_de_otro_usuario_no_se_toca(self):
        otro = self.escribir(os.path.join(self.e.dir, "otro"), "intacto"); os.symlink(otro, self.apt)
        c = self.por_id(self.revisar())["clave_apt"]; self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"])
        os.remove(self.apt); self.escribir(self.apt, "claves viejas"); self.ctx.uid_root = os.getuid() + 1
        self.assertFalse(self.por_id(self.revisar())["clave_apt"]["reparable"])

    def test_un_llavero_con_otro_nombre_no_se_repara(self):
        """El postinst solo pone al día sentinel-archive-keyring.gpg: otro archivo de /etc/apt/keyrings podría ser de otro repositorio."""
        otro = self.escribir(os.path.join(self.ctx.apt_keyrings, "compartido.gpg"), "claves de otro")
        self.escribir(self.ctx.apt_lista, f"deb [signed-by={otro}] https://ejemplo.org/apt stable main\n")
        c = self.por_id(self.revisar())["clave_apt"]
        self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"]); self.assertIn("otro repositorio", c["texto"]); self.assertIn(otro, c["arreglo"])

    def test_falta_el_llavero_que_pide_apt(self):
        c = self.por_id(self.revisar())["clave_apt"]; self.assertEqual(c["estado"], "aviso"); self.assertFalse(c["reparable"]); self.assertIn("LEEME", c["arreglo"])

    def test_deb822(self):
        self.escribir(self.ctx.apt_lista, f"Types: deb\nURIs: https://x\nSigned-By: {self.apt}\n"); self.escribir(self.apt, "claves viejas")
        self.assertEqual(self.por_id(self.revisar())["clave_apt"]["estado"], "aviso")


class ActualizacionesTests(Base):
    def test_valores_de_la_configuracion(self):
        self.e.cfg.set("update", "check", "no"); self.e.cfg.set("update", "auto", "no")
        r = self.revisar(); c = self.por_id(r)["act_config"]
        self.assertIn("check): no", c["texto"]); self.assertIn("auto): no", c["texto"])
        self.assertFalse({"act_timer", "act_consulta"} & set(self.por_id(r)))

    def test_el_temporizador_apagado_es_un_aviso_solo_si_hay_actualizacion_automatica(self):
        self.eq.activos["sentinel-update.timer"] = "inactive"
        c = self.por_id(self.revisar())["act_timer"]; self.assertEqual(c["estado"], "aviso"); self.assertIn("enable --now sentinel-update.timer", c["arreglo"])
        self.e.cfg.set("update", "auto", "no"); self.assertNotIn("act_timer", self.por_id(self.revisar()))

    def test_error_de_la_ultima_consulta(self):
        core.atomic_write_json(update.cache_path(), {"current": core.VERSION, "error": "sin_conexion", "checked_at": AHORA}, 0o644)
        c = self.por_id(self.revisar())["act_consulta"]; self.assertEqual(c["estado"], "aviso"); self.assertIn("no hay conexión con GitHub", c["texto"])

    def test_ultimo_intento(self):
        reg = {"ts": AHORA, "desde": "2.1.0", "hacia": "2.2.0", "ok": True, "etapa": "listo", "motivo": "", "automatica": False, "vuelta_atras": None}
        core.atomic_write_json(update.ultimo_path(), reg, 0o644)
        self.assertEqual(self.por_id(self.revisar())["act_ultimo"]["estado"], "ok")
        core.atomic_write_json(update.ultimo_path(), dict(reg, ok=False, etapa="huella", motivo="no coincide"), 0o644)
        c = self.por_id(self.revisar())["act_ultimo"]; self.assertEqual(c["estado"], "aviso"); self.assertIn("huella", c["texto"])
        core.atomic_write_json(update.ultimo_path(), dict(reg, ok=False, etapa="vuelta_atras", motivo="x", vuelta_atras="fallida"), 0o644)
        c = self.por_id(self.revisar())["act_ultimo"]; self.assertEqual(c["estado"], "fallo")
        core.atomic_write_json(update.ultimo_path(), dict(reg, ok=False, etapa="arranque", vuelta_atras="hecha"), 0o644)
        self.assertEqual(self.por_id(self.revisar())["act_ultimo"]["estado"], "aviso")                     # volvió bien a la anterior: avisa, no es un fallo


class MonitorTests(Base):
    def test_activo_con_latido_reciente(self):
        c = self.por_id(self.revisar())["monitor"]; self.assertEqual(c["estado"], "ok"); self.assertIn("5 s", c["texto"])

    def test_servicio_parado(self):
        self.eq.activos["sentinel-monitor"] = "inactive"
        c = self.por_id(self.revisar())["monitor"]; self.assertEqual(c["estado"], "fallo"); self.assertIn("sentinel iniciar", c["arreglo"])

    def test_latido_viejo_o_inexistente(self):
        self.latido(120); self.assertEqual(self.por_id(self.revisar())["monitor"]["estado"], "fallo")
        self.latido(119); self.assertEqual(self.por_id(self.revisar())["monitor"]["estado"], "ok")
        os.remove(os.path.join(core.state_dir(), "heartbeat.json")); self.assertEqual(self.por_id(self.revisar())["monitor"]["estado"], "fallo")


class OrdenTests(Base):
    def correr(self, *argv, root=True):
        self.ctx.es_root = root
        orig = doctor.revisar
        buf = io.StringIO()
        with mock.patch.object(doctor, "revisar", lambda cfg=None, ctx=None: orig(cfg, self.ctx)), contextlib.redirect_stdout(buf):
            rc = cli.main(["doctor", *argv])
        return rc, buf.getvalue()

    def test_texto_sano(self):
        rc, out = self.correr()
        self.assertEqual(rc, 0); self.assertIn("[ok]", out); self.assertNotIn("[aviso]", out); self.assertIn("Resumen: 9 bien, 0 aviso(s), 0 fallo(s).", out); self.assertNotIn("--reparar", out)
        self.assertNotIn("sin permisos de administrador", out)

    def test_texto_con_problemas_dice_como_arreglar_y_cuantos_se_reparan(self):
        os.makedirs(self.ctx.destino + ".nuevo"); os.remove(self.clave)
        rc, out = self.correr()
        self.assertEqual(rc, 1); self.assertIn("[fallo]", out); self.assertIn("[aviso]", out); self.assertIn("Cómo arreglarlo:", out)
        self.assertIn("1 problema(s) se pueden reparar con: sudo sentinel doctor --reparar", out)

    def test_sin_root_lo_dice(self):
        rc, out = self.correr(root=False)
        self.assertIn("sin permisos de administrador", out); self.assertIn("sudo sentinel doctor", out)

    def test_json(self):
        os.remove(self.clave)
        rc, out = self.correr("--json")
        d = json.loads(out)
        self.assertEqual(rc, 1); self.assertEqual(d["salida"], 1); self.assertEqual(d["version"], core.VERSION); self.assertTrue(d["root"])
        c = {x["id"]: x for x in d["checks"]}["clave"]
        self.assertEqual(c["estado"], "fallo"); self.assertTrue(c["arreglo"]); self.assertFalse(c["reparable"])
        self.assertEqual(set(d["resumen"]), {"ok", "aviso", "fallo", "reparables"})

    def test_solo_mirar_no_pide_pin(self):
        self.assertTrue(callable(cli.cmd_doctor))
        with mock.patch.object(cli.core, "is_root", return_value=True), mock.patch.object(cli.pin, "required", return_value=True):
            ns = mock.Mock(fn=cli.cmd_doctor, reparar=False)
            self.assertFalse(cli._protected(ns))


if __name__ == "__main__":
    unittest.main()
