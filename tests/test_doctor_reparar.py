"""`sentinel doctor --reparar`: solo arregla lo marcado como reparable, anuncia cada acción, anota los cambios como propios y respeta el PIN."""
import contextlib
import hashlib
import io
import json
import os
import unittest
from unittest import mock

from helpers import core
from sentinel import cli, doctor, update
from test_doctor import Base


class FalsaReferencia:
    """Una referencia de integridad de mentira: dice qué rutas vigila y anota qué se le acepta."""
    aceptadas = []
    vigiladas = {}

    def __init__(self, *a, **k):
        pass

    def load(self):
        return {"files": dict(FalsaReferencia.vigiladas)} if FalsaReferencia.vigiladas is not None else None

    def accept(self, paths=None, exacto=False):
        FalsaReferencia.aceptadas.append(list(paths))


class ReparacionBase(Base):
    def setUp(self):
        super().setUp()
        self.eventos = []                                   # el orden de las cosas: marcar, tocar, aceptar
        FalsaReferencia.aceptadas, FalsaReferencia.vigiladas = [], {}
        marcar = mock.patch.object(cli.endurecer, "_marcar_cambio_propio", side_effect=lambda r: self.eventos.append(("marcar", sorted(r))))
        self.marcar = marcar.start(); self.addCleanup(marcar.stop)
        for p in (mock.patch.object(cli.fim, "Fim", FalsaReferencia), mock.patch.object(doctor, "Ctx", lambda: self.ctx), mock.patch.object(cli.core, "is_root", return_value=True),
                  mock.patch.object(cli.pin, "required", return_value=False)):
            p.start(); self.addCleanup(p.stop)
        orig = FalsaReferencia.accept
        FalsaReferencia.accept = lambda s, paths=None, exacto=False: (self.eventos.append(("aceptar", sorted(paths))), orig(s, paths, exacto))[1]
        self.addCleanup(setattr, FalsaReferencia, "accept", orig)

    def reparar(self, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["doctor", "--reparar", *extra])
        return rc, buf.getvalue()

    def hay_deb(self):
        self.origen("deb"); self.eq.dpkg = True


class ReparacionesTests(ReparacionBase):
    def test_quita_el_enlace_sobrante_anunciandolo_y_lo_anota_antes_y_lo_acepta_despues(self):
        self.hay_deb(); os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        FalsaReferencia.vigiladas = {self.ctx.enlace_local: {}}
        rc, out = self.reparar()
        self.assertFalse(os.path.lexists(self.ctx.enlace_local)); self.assertEqual(rc, 0, out)
        self.assertIn("→ Quitar el enlace sobrante", out); self.assertIn("hecho: enlace quitado", out); self.assertIn("Después de reparar: Resumen: 8 bien, 0 aviso(s), 0 fallo(s)", out)
        self.assertEqual([e[0] for e in self.eventos], ["marcar", "aceptar"]); self.assertEqual(self.eventos[1][1], [self.ctx.enlace_local])

    def test_unidades_viejas_se_quitan_y_despues_systemctl_daemon_reload(self):
        self.hay_deb()
        for n in ("sentinel-monitor.service", "sentinel-scan.timer"):
            self.escribir(os.path.join(self.ctx.lib_systemd, n), "Sentinel"); self.escribir(os.path.join(self.ctx.etc_systemd, n), "Sentinel viejo")
        ajena = self.escribir(os.path.join(self.ctx.etc_systemd, "sentinel-ajena.service"), "otra cosa")
        propias = [os.path.join(self.ctx.etc_systemd, n) for n in ("sentinel-monitor.service", "sentinel-scan.timer")]
        FalsaReferencia.vigiladas = {p: {} for p in propias}
        rc, out = self.reparar()
        self.assertEqual(rc, 0, out); self.assertFalse(any(os.path.lexists(p) for p in propias)); self.assertTrue(os.path.exists(ajena))
        self.assertIn(["systemctl", "daemon-reload"], self.eq.ordenes)
        self.assertIn("2 copia(s) quitada(s)", out); self.assertIn("systemd recargado", out)
        self.assertEqual(self.eventos[-1], ("aceptar", sorted(propias))); self.assertEqual(self.eventos[0][0], "marcar")

    def test_sin_unidades_que_quitar_no_se_recarga_systemd(self):
        self.hay_deb(); os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        self.reparar(); self.assertNotIn(["systemctl", "daemon-reload"], self.eq.ordenes)

    def test_carpetas_sobrantes_se_borran(self):
        for s in (".nuevo", ".viejo", ".fallida", ".anterior"):
            d = self.ctx.destino + s; os.makedirs(os.path.join(d, "sub")); self.escribir(os.path.join(d, "sub", "a"))
        rc, out = self.reparar()
        self.assertEqual(rc, 0, out)
        for s in (".nuevo", ".viejo", ".fallida", ".anterior"):
            self.assertFalse(os.path.lexists(self.ctx.destino + s))
        self.assertTrue(os.path.isdir(self.ctx.destino)); self.assertTrue(os.path.isfile(os.path.join(self.ctx.destino, "origen")))         # la instalación de verdad, intacta

    def test_con_una_actualizacion_en_curso_no_borra_nada(self):
        os.makedirs(self.ctx.destino + ".nuevo"); self.eq.activos["sentinel-update"] = "active"
        rc, out = self.reparar()
        self.assertTrue(os.path.isdir(self.ctx.destino + ".nuevo")); self.assertIn("No hay nada que se pueda reparar solo", out); self.assertEqual(rc, 1)
        self.assertEqual(self.eventos, [])

    def test_si_la_actualizacion_empieza_justo_antes_de_borrar_no_borra(self):
        os.makedirs(self.ctx.destino + ".nuevo")
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]; self.eq.activos["sentinel-update"] = "active"        # entre revisar y reparar
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([r["ok"] for r in res], [False]); self.assertTrue(os.path.isdir(self.ctx.destino + ".nuevo"))

    def test_si_el_monitor_cae_justo_antes_de_borrar_no_borra(self):
        os.makedirs(self.ctx.destino + ".anterior")
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]; self.eq.activos["sentinel-monitor"] = "failed"      # entre revisar y reparar
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([r["ok"] for r in res], [False]); self.assertIn("no está funcionando", res[0]["resultado"]); self.assertTrue(os.path.isdir(self.ctx.destino + ".anterior"))

    def test_llavero_de_apt_se_pone_al_dia_de_golpe_y_sin_restos(self):
        apt = os.path.join(self.ctx.apt_keyrings, "sentinel-archive-keyring.gpg")
        self.escribir(self.ctx.llavero_paquete, "claves nuevas"); self.escribir(apt, "claves viejas"); os.chmod(apt, 0o600)
        self.escribir(self.ctx.apt_lista, f"deb [signed-by={apt}] https://x stable main\n")
        rc, out = self.reparar()
        self.assertEqual(rc, 0, out)
        with open(apt) as f:
            self.assertEqual(f.read(), "claves nuevas")
        self.assertEqual(os.stat(apt).st_mode & 0o777, 0o644); self.assertEqual(os.listdir(self.ctx.apt_keyrings), ["sentinel-archive-keyring.gpg"])
        self.assertEqual(self.eventos[0][0], "marcar")                      # no está en la referencia: no se acepta nada

    def test_llavero_no_sigue_enlaces_aunque_cambie_despues_de_revisar(self):
        apt = os.path.join(self.ctx.apt_keyrings, "sentinel-archive-keyring.gpg")
        self.escribir(self.ctx.llavero_paquete, "claves nuevas"); self.escribir(apt, "claves viejas")
        self.escribir(self.ctx.apt_lista, f"deb [signed-by={apt}] https://x stable main\n")
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]
        otro = self.escribir(os.path.join(self.e.dir, "otro"), "intacto"); os.remove(apt); os.symlink(otro, apt)
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([r["ok"] for r in res], [False]); self.assertTrue(os.path.islink(apt))
        with open(otro) as f:
            self.assertEqual(f.read(), "intacto")

    def test_el_enlace_que_cambio_despues_de_revisar_no_se_quita(self):
        self.hay_deb(); os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        checks = doctor.revisar(self.e.cfg, self.ctx)["checks"]
        os.remove(self.ctx.enlace_local); self.escribir(self.ctx.enlace_local, "otro programa")
        res = doctor.reparar(checks, self.ctx, lambda *a: None)
        self.assertEqual([r["ok"] for r in res], [False]); self.assertTrue(os.path.isfile(self.ctx.enlace_local))


class LoQueNoSeTocaTests(ReparacionBase):
    def test_nunca_toca_la_configuracion_la_clave_ni_lo_no_reparable(self):
        conf = os.environ["SENTINEL_CONF"]
        huella = lambda p: hashlib.sha256(open(p, "rb").read()).hexdigest()
        self.hay_deb(); self.eq.snap = True
        antes = (huella(conf), huella(self.clave), huella(os.path.join(self.ctx.destino, "origen")))                                         # un Snap junto al .deb: no reparable
        os.symlink(self.ctx.programa(), self.ctx.enlace_local); os.makedirs(self.ctx.destino + ".nuevo")
        rc, out = self.reparar()
        self.assertEqual(rc, 1, out)                                                   # queda el aviso del Snap
        self.assertEqual((huella(conf), huella(self.clave), huella(os.path.join(self.ctx.destino, "origen"))), antes)
        self.assertIn("Lo que queda se arregla a mano", out)
        self.assertEqual({r for r in os.listdir(os.path.dirname(self.ctx.destino))}, {"sentinel"})

    def test_los_avisos_sin_reparacion_no_se_anuncian_como_acciones(self):
        self.escribir(self.ctx.enlace_local, "un programa que no es el enlace"); self.hay_deb()
        rc, out = self.reparar()
        self.assertNotIn("→", out); self.assertTrue(os.path.isfile(self.ctx.enlace_local)); self.assertEqual(rc, 1)

    def test_los_tipos_desconocidos_se_ignoran(self):
        res = doctor.reparar([{"id": "x", "reparar": {"tipo": "borrar_todo", "rutas": ["/"], "anuncio": "no"}}], self.ctx, lambda *a: None)
        self.assertEqual(res, [])

    def test_rutas_inesperadas_se_rechazan(self):
        casos = [{"tipo": "enlace", "rutas": ["/etc/passwd"]}, {"tipo": "carpetas", "rutas": [self.ctx.destino]}, {"tipo": "carpetas", "rutas": ["/tmp"]},
                 {"tipo": "unidades", "rutas": ["/etc/passwd"]}, {"tipo": "llavero", "rutas": ["/etc/passwd"], "origen": self.ctx.llavero_paquete}]
        otro = self.escribir(os.path.join(self.ctx.apt_keyrings, "compartido.gpg"), "claves de otro")         # un llavero que no es el de Sentinel
        self.escribir(self.ctx.llavero_paquete, "claves nuevas")
        casos.append({"tipo": "llavero", "rutas": [otro], "origen": self.ctx.llavero_paquete})
        for r in casos:
            res = doctor.reparar([{"id": "x", "reparar": dict(r, anuncio="x")}], self.ctx, lambda *a: None)
            self.assertFalse(res[0]["ok"], r)
        self.assertTrue(os.path.isdir(self.ctx.destino)); self.assertTrue(os.path.exists("/etc/passwd"))
        with open(otro) as f:
            self.assertEqual(f.read(), "claves de otro")


class PermisosTests(ReparacionBase):
    def test_sin_administrador_no_hace_nada(self):
        os.makedirs(self.ctx.destino + ".nuevo")
        with mock.patch.object(cli.core, "is_root", return_value=False):
            rc, out = self.reparar()
        self.assertEqual(rc, 1); self.assertIn("necesita permisos de administrador", out); self.assertIn("sudo sentinel doctor --reparar", out)
        self.assertTrue(os.path.isdir(self.ctx.destino + ".nuevo")); self.assertEqual(self.eventos, [])

    def test_pide_el_pin_solo_con_reparar(self):
        ns = lambda reparar: mock.Mock(fn=cli.cmd_doctor, reparar=reparar, pin_stdin=False)
        self.assertTrue(cli._protected(ns(True))); self.assertFalse(cli._protected(ns(False)))
        with mock.patch.object(cli.pin, "required", return_value=True), mock.patch.object(cli.pin, "ask", return_value="0000"), \
             mock.patch.object(cli.pin, "verify", return_value=(False, "PIN incorrecto")), mock.patch.object(cli.pin, "stop_authorized", return_value=False):
            self.assertEqual(cli.gate(ns(True)), 2)                      # PIN malo: no se repara
            self.assertIsNone(cli.gate(ns(False)))                       # solo mirar nunca pide PIN

    def test_json(self):
        self.hay_deb(); os.symlink(self.ctx.programa(), self.ctx.enlace_local)
        rc, out = self.reparar("--json")
        d = json.loads(out)
        self.assertEqual(rc, 0); self.assertEqual([(x["id"], x["ok"]) for x in d["acciones"]], [("mezcla_enlace", True)]); self.assertEqual(d["revision"]["salida"], 0)
        self.assertFalse(os.path.lexists(self.ctx.enlace_local))


if __name__ == "__main__":
    unittest.main()
