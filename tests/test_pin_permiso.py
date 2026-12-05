"""El permiso temporal del PIN (stop_ok.json) solo dura lo que dura la operación autorizada y tiene alcance (S1, I18)."""
import io
import os
import tempfile
import unittest
from unittest import mock

from helpers import core
from sentinel import cli, pin, plataforma, servicio, update

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"SENTINEL_PIN": os.path.join(self.d, "pin"), "SENTINEL_STATE": self.d, "SENTINEL_LOG": self.d,
                                                "SENTINEL_CONF": os.path.join(self.d, "s.conf")})
        self.env.start(); self.addCleanup(self.env.stop)
        for m in (mock.patch.object(core, "is_root", return_value=True), mock.patch.object(pin, "ITERS", 1000),
                  mock.patch.object(core.Alerter, "desktop"), mock.patch.object(core.Alerter, "_channels")):      # nada de avisos reales en pantalla
            m.start(); self.addCleanup(m.stop)
        pin._stdin_lines = None
        pin.set_pin("secreto-1")
        with open(os.path.join(self.d, "s.conf"), "w") as f:
            f.write("[general]\nenable_desktop = no\nenable_journal = no\n")

    def run_cli(self, args, stdin=""):
        pin._stdin_lines = None
        with mock.patch("sys.stdin", io.StringIO(stdin)), mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            return cli.main(args)


class ReinicioTests(Base):
    def setUp(self):
        super().setUp()
        for m in (mock.patch.object(cli, "_hay_servicios", return_value=True), mock.patch.object(core, "conf_path", return_value="/etc/sentinel/sentinel.conf")):
            m.start(); self.addCleanup(m.stop)

    def test_tras_reiniciar_el_permiso_queda_retirado(self):
        visto = {}

        def reinicio():
            visto["parar"] = pin.stop_authorized(); visto["aceptar"] = pin.stop_authorized(pin.ALCANCE_ACEPTAR)
            return True
        with mock.patch.object(servicio, "reiniciar_monitor", side_effect=reinicio):
            cli._reiniciar_monitor_autorizado()
        self.assertTrue(visto["parar"])                       # durante el reinicio el monitor puede detenerse sin alerta
        self.assertFalse(visto["aceptar"])                    # pero ese permiso no sirve para despedida ni baseline accept
        self.assertFalse(pin.stop_authorized())

    def test_se_retira_aunque_el_reinicio_falle(self):
        with mock.patch.object(servicio, "reiniciar_monitor", side_effect=OSError("x")):
            with self.assertRaises(OSError):
                cli._reiniciar_monitor_autorizado()
        self.assertFalse(pin.stop_authorized())

    def test_si_no_se_confirma_la_parada_caduca_sola(self):
        with mock.patch.object(servicio, "reiniciar_monitor", return_value=False):    # macOS: el proceso viejo aún no terminó
            cli._reiniciar_monitor_autorizado()
        self.assertTrue(pin.stop_authorized())                # no se retira ya: evitaría una falsa alerta
        with mock.patch.object(core, "now", return_value=core.now() + 61):
            self.assertFalse(pin.stop_authorized())

    def test_un_permiso_de_reinicio_no_deja_saltarse_el_pin(self):
        pin.authorize_stop(60, (pin.ALCANCE_PARAR,))
        for fn, extra in (("cmd_despedida", {}), ("cmd_baseline", {"action": "accept"}), ("cmd_baseline", {"action": "paquete"})):
            a = cli.argparse.Namespace(fn=getattr(cli, fn), pin_stdin=True, **extra)
            with mock.patch.object(pin, "next_stdin_line", return_value="equivocado"):
                self.assertEqual(cli.gate(a), 2, fn)
        self.assertEqual(self.run_cli(["--pin-stdin", "despedida"], "equivocado\n"), 2)

    def test_el_permiso_del_instalador_si_deja_aceptar_sin_repetir_el_pin(self):
        pin.authorize_stop()                                  # lo que concede «pin autorizar» tras demostrar el PIN
        self.assertEqual(self.run_cli(["--pin-stdin", "baseline", "accept", "/opt/sentinel"], ""), 0)   # sin pedir el PIN otra vez
        self.assertEqual(self.run_cli(["--pin-stdin", "pin", "autorizar"], ""), 0)                      # y «autorizar» tampoco pregunta de nuevo

    def test_el_permiso_del_instalador_deja_aceptar_el_paquete_sin_repetir_el_pin(self):
        pin.authorize_stop()
        a = cli.argparse.Namespace(fn=cli.cmd_baseline, pin_stdin=True, action="paquete")
        with mock.patch.object(pin, "next_stdin_line", return_value="equivocado") as pide:
            self.assertIsNone(cli.gate(a))
        pide.assert_not_called()

    def test_baseline_paquete_sin_permiso_pide_el_pin(self):
        a = cli.argparse.Namespace(fn=cli.cmd_baseline, pin_stdin=True, action="paquete")
        with mock.patch.object(pin, "next_stdin_line", return_value="equivocado"):
            self.assertEqual(cli.gate(a), 2)
        with mock.patch.object(pin, "next_stdin_line", return_value="secreto-1"):
            self.assertIsNone(cli.gate(a))

    def test_autorizar_con_un_permiso_de_reinicio_si_pregunta(self):
        pin.authorize_stop(60, (pin.ALCANCE_PARAR,))
        with mock.patch.object(pin, "ask", return_value="secreto-1") as ask:
            self.assertEqual(self.run_cli(["pin", "autorizar"]), 0)
        ask.assert_called_once()
        self.assertTrue(pin.stop_authorized(pin.ALCANCE_ACEPTAR))

    def test_revocar_lo_usan_los_instaladores(self):
        pin.authorize_stop()
        self.assertEqual(self.run_cli(["pin", "revocar"]), 0)
        self.assertFalse(pin.stop_authorized())
        for archivo in ("install.sh", "install-mac.sh", "uninstall.sh", "uninstall-mac.sh", "packaging/debian/postinst", "packaging/debian/prerm"):
            with open(os.path.join(ROOT, archivo), encoding="utf-8") as f:
                self.assertIn("pin revocar", f.read(), archivo)

    def test_un_permiso_sin_alcance_de_la_version_anterior_vale_entero(self):
        """La 2.12.5 concede el permiso sin alcance al hacer la actualización automática a esta versión: el postinst nuevo debe poder
        aceptar la referencia sin volver a pedir el PIN (sin terminal abriría una ventana en el escritorio)."""
        core.atomic_write_json(os.path.join(self.d, "stop_ok.json"), {"until": core.now() + 60})
        self.assertTrue(pin.stop_authorized()); self.assertTrue(pin.stop_authorized(pin.ALCANCE_ACEPTAR))

    def test_un_permiso_con_alcance_parar_no_sirve_para_aceptar(self):
        pin.authorize_stop(60, (pin.ALCANCE_PARAR,))
        self.assertTrue(pin.stop_authorized()); self.assertFalse(pin.stop_authorized(pin.ALCANCE_ACEPTAR))


class ServicioMacTests(unittest.TestCase):
    @staticmethod
    def run_fake(pids):
        llamadas = []
        pids = list(pids)

        def run(cmd, t=0):
            llamadas.append(cmd)
            if cmd[:2] == ["launchctl", "print"]:
                pid = pids.pop(0) if len(pids) > 1 else pids[0]
                return 0, "state = running\n" + (f"\tpid = {pid}\n" if pid else "")
            return 0, ""
        return run, llamadas

    def test_espera_a_que_el_proceso_viejo_termine(self):
        run, llamadas = self.run_fake(["100", "100", "100", "200"])    # estado, pid previo, el pid sigue igual y luego cambia
        with mock.patch.object(plataforma, "ES_MAC", True):
            self.assertTrue(servicio.reiniciar_monitor(run, espera=5, dormir=lambda s: None))
        self.assertIn(["launchctl", "kickstart", "-k", f"system/{servicio.PREFIJO}monitor"], llamadas)

    def test_si_el_pid_no_cambia_no_se_confirma(self):
        run, _ = self.run_fake(["100"])
        with mock.patch.object(plataforma, "ES_MAC", True):
            self.assertFalse(servicio.reiniciar_monitor(run, espera=0.05, dormir=lambda s: None))


class UpdateTests(Base):
    def correr_instalar(self, install_fn):
        visto = {}

        def fake(cfg, log=print):
            visto["durante"] = pin.stop_authorized(pin.ALCANCE_ACEPTAR)
            return install_fn()
        with mock.patch.object(update, "install", side_effect=fake):
            rc = self.run_cli(["--pin-stdin", "update", "--instalar"], "secreto-1\n")
        return rc, visto

    def test_update_instalar_correcta_fallida_o_al_dia(self):
        casos = (("correcta", lambda: (True, "Sentinel actualizado a la versión 9."), 0), ("fallida", lambda: (False, "La instalación falló"), 1),
                 ("al día", lambda: (True, "Ya tienes la última versión (9)."), 0))
        for nombre, fn, esperado in casos:
            with self.subTest(nombre):
                rc, visto = self.correr_instalar(fn)
                self.assertEqual(rc, esperado)
                self.assertTrue(visto["durante"])             # el instalador sí puede aceptar sin volver a pedir el PIN
                self.assertFalse(pin.stop_authorized(), nombre)

    def test_update_instalar_que_revienta_tambien_retira_el_permiso(self):
        def revienta():
            raise RuntimeError("x")
        with self.assertRaises(RuntimeError):
            self.correr_instalar(revienta)
        self.assertFalse(pin.stop_authorized())

    def auto(self, hay_version, install_fn):
        with mock.patch.object(update, "check", return_value={"available": hay_version, "current": "8"}), \
                mock.patch.object(update, "install", side_effect=install_fn), mock.patch.object(plataforma, "ES_MAC", False), \
                mock.patch("sentinel.sigcheck.key_path", return_value=os.path.join(self.d, "s.conf")), mock.patch.dict(os.environ, {"SNAP": ""}):
            update.automatica(core.load_config(), log=lambda *a: None)

    def test_actualizacion_automatica_retira_el_permiso(self):
        for nombre, fn in (("correcta", lambda *a, **k: (True, "Sentinel actualizado a la versión 9.")), ("fallida", lambda *a, **k: (False, "falló")),
                           ("al día", lambda *a, **k: (True, "Ya tienes la última versión (9)."))):
            with self.subTest(nombre):
                self.auto(True, fn)
                self.assertFalse(pin.stop_authorized(), nombre)

    def test_renovar_el_permiso_durante_la_actualizacion_no_amplia_su_alcance(self):
        update._renovar_permiso()
        self.assertFalse(pin.stop_authorized(pin.ALCANCE_PARAR))         # sin permiso vigente no concede nada
        pin.authorize_stop(10, (pin.ALCANCE_PARAR,))
        update._renovar_permiso()
        self.assertTrue(pin.stop_authorized(pin.ALCANCE_PARAR))
        self.assertFalse(pin.stop_authorized(pin.ALCANCE_ACEPTAR))       # solo se alarga lo que ya estaba concedido
        hasta = core.read_json(os.path.join(self.d, "stop_ok.json"))["until"]
        self.assertGreater(hasta, core.now() + 60)

    def test_actualizacion_automatica_sin_version_nueva_no_deja_permiso(self):
        self.auto(False, lambda *a: (True, ""))
        self.assertFalse(pin.stop_authorized())


if __name__ == "__main__":
    unittest.main()
