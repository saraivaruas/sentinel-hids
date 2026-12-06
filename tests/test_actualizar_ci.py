"""La CI prueba la actualización de la versión publicada al .deb nuevo (D.2): el trabajo, el script y sus ayudas tienen que existir y ser coherentes.

Lo que necesita root y systemd (instalar de verdad) solo corre en la CI; aquí se prueba lo que se puede ejecutar sin ellos, con sustitutos."""
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "tests", "actualizar", "probar.sh")
ELEGIR = os.path.join(ROOT, "tests", "actualizar", "elegir.py")
FLUJO = os.path.join(ROOT, ".github", "workflows", "paquetes.yml")

sys.path.insert(0, os.path.join(ROOT, "tests", "actualizar"))
import elegir  # noqa: E402


def trabajo():
    with open(FLUJO, encoding="utf-8") as f:
        texto = f.read()
    return texto[texto.index("  actualizar:\n"):texto.index("  appstream:\n")]


def correr(*args, entorno=None):
    return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=60, env=dict(os.environ, **(entorno or {})))


class TrabajoDeLaCITests(unittest.TestCase):
    def test_el_trabajo_existe_con_su_matriz_y_llama_al_script(self):
        t = trabajo()
        self.assertIn("Actualizar de la versión publicada al .deb nuevo (${{ matrix.desde }}, ${{ matrix.os }})", t)
        self.assertIn("os: [ubuntu-22.04, ubuntu-24.04]", t)
        self.assertIn("desde: [deb, tarball]", t)
        self.assertIn("runs-on: ${{ matrix.os }}", t)
        self.assertNotIn("container:", t)                      # corre en la máquina de GitHub: systemd de verdad
        self.assertIn("fail-fast: false", t)
        self.assertIn("GH_TOKEN: ${{ github.token }}", t)
        self.assertIn("./packaging/build-deb.sh", t)
        self.assertIn("sudo bash tests/actualizar/probar.sh", t)
        self.assertIn('"$DESDE" "$CARPETA" "$DEB_NUEVO" "$NUEVA"', t)

    def test_elige_la_publicacion_anterior_y_sube_la_version_solo_en_la_copia_de_la_ci(self):
        t = trabajo()
        self.assertIn("gh release list", t)
        self.assertIn("elegir.py anterior", t)
        self.assertIn("elegir.py nueva", t)
        self.assertIn("sed -i", t)
        self.assertIn("sentinel/core.py", t)

    def test_verifica_la_firma_y_las_huellas_de_la_publicacion_anterior(self):
        t = trabajo()
        self.assertIn("gh release download", t)
        self.assertIn("-p 'sentinel*' -p 'SHA256SUMS*'", t)
        self.assertIn('python3 tests/firma/verificar_publicada.py "$CARPETA"', t)      # gpg y el verificador propio, sin importar claves en el runner
        self.assertNotIn("--import", t)
        self.assertIn("sha256sum -c --ignore-missing", t)
        self.assertLess(t.index("verificar_publicada.py"), t.index("sha256sum -c --ignore-missing"))
        self.assertLess(t.index("sha256sum -c --ignore-missing"), t.index("tests/actualizar/probar.sh"))
        self.assertNotIn("|| true", t)                         # si algo falla, el trabajo falla

    def test_el_yaml_es_valido_y_el_trabajo_tiene_la_matriz(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML no está instalado")
        with open(FLUJO, encoding="utf-8") as f:
            job = yaml.safe_load(f)["jobs"]["actualizar"]
        self.assertEqual(job["strategy"]["matrix"], {"os": ["ubuntu-22.04", "ubuntu-24.04"], "desde": ["deb", "tarball"]})
        self.assertEqual(job["runs-on"], "${{ matrix.os }}")


class ScriptTests(unittest.TestCase):
    def test_es_ejecutable_y_su_sintaxis_es_valida(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK))
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)

    def test_un_desde_desconocido_sale_con_error_sin_tocar_nada(self):
        for desde in ("snap", "rpm", "", "DEB"):
            r = correr(desde, "/nada", "/nada.deb", "9.9.9")
            self.assertEqual(r.returncode, 2, (desde, r.stdout, r.stderr))
            self.assertIn("no es válido", r.stderr)
            self.assertNotIn("==", r.stdout)                   # no llegó a ningún paso
        r = correr()
        self.assertEqual(r.returncode, 2)

    def test_faltan_argumentos(self):
        r = correr("deb", "/nada")
        self.assertEqual(r.returncode, 2)
        self.assertIn("Faltan argumentos", r.stderr)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "con root la prueba de verdad se pondría en marcha")
    def test_sin_root_no_hace_nada(self):
        r = correr("deb", "/nada", "/nada.deb", "9.9.9")
        self.assertEqual(r.returncode, 2)
        self.assertIn("root", r.stderr)

    def test_espera_del_latido_de_verdad_con_un_systemctl_falso(self):
        with open(SCRIPT, encoding="utf-8") as f:
            s = f.read()
        bloque = s[s.index("# --- latido: inicio"):s.index("# --- latido: fin ---")]
        with tempfile.TemporaryDirectory() as d:
            falsos = os.path.join(d, "bin"); os.makedirs(falsos)
            with open(os.path.join(falsos, "systemctl"), "w") as f:
                f.write('#!/bin/sh\n[ "$1" = is-active ] && [ "${FALSO_ACTIVO:-1}" = 1 ]\n')
            os.chmod(os.path.join(falsos, "systemctl"), 0o755 | stat.S_IXUSR)
            with open(os.path.join(d, "heartbeat.json"), "w") as f:
                json.dump({"epoch": 1, "pid": 2, "version": "2.12.7"}, f)

            def espera(version, activo="1", segundos=2):
                return subprocess.run(["bash", "-c", f'set -euo pipefail; ESTADO="{d}"; {bloque}\nesperar_monitor "{version}" {segundos}'], capture_output=True, text=True, timeout=30,
                                      env=dict(os.environ, PATH=falsos + os.pathsep + os.environ["PATH"], FALSO_ACTIVO=activo)).returncode
            self.assertEqual(espera("2.12.7"), 0)              # activo y con su versión
            self.assertEqual(espera("2.12.8"), 1)              # el latido todavía dice la anterior
            self.assertEqual(espera("2.12.7", activo="0"), 1)  # servicio parado
            with open(os.path.join(d, "heartbeat.json"), "w") as f:
                f.write("no es json")
            self.assertEqual(espera("2.12.7"), 1)              # latido ilegible: no es un error del script, solo no coincide


class AyudasTests(unittest.TestCase):
    PUBLICACIONES = [{"tagName": "v2.12.7", "isDraft": False, "isPrerelease": False}, {"tagName": "v2.12.6", "isDraft": False, "isPrerelease": False},
                     {"tagName": "v2.12.5", "isDraft": False, "isPrerelease": False}]

    def test_la_anterior_es_la_que_tienen_hoy_los_usuarios(self):
        # HEAD sin subir la versión (la misma que la última publicada): se actualiza desde esa, y «nueva» construye «2.12.7.1»
        self.assertEqual(elegir.anterior(self.PUBLICACIONES, "2.12.7"), "v2.12.7")
        self.assertEqual(elegir.nueva("2.12.7", elegir.anterior(self.PUBLICACIONES, "2.12.7")[1:]), "2.12.7.1")
        # HEAD con la versión ya subida y aún sin publicar
        self.assertEqual(elegir.anterior(self.PUBLICACIONES, "2.12.8"), "v2.12.7")
        # nunca una publicada más nueva que HEAD (no sería una actualización), ni por orden de texto
        self.assertEqual(elegir.anterior(self.PUBLICACIONES, "2.12.6"), "v2.12.6")
        self.assertEqual(elegir.anterior([{"tagName": "v2.12.10"}, {"tagName": "v2.12.9"}], "2.12.10"), "v2.12.10")
        self.assertEqual(elegir.anterior([{"tagName": "v2.12.9"}, {"tagName": "v2.12.10"}], "2.12.11"), "v2.12.10")
        self.assertEqual(elegir.anterior(self.PUBLICACIONES, "2.12.4"), "")
        self.assertEqual(elegir.anterior([], "2.12.7"), "")
        borradores = [{"tagName": "v2.13.0", "isDraft": True}, {"tagName": "v2.12.9-rc1", "isPrerelease": True}, {"tagName": "nightly"}] + self.PUBLICACIONES
        self.assertEqual(elegir.anterior(borradores, "2.13.0"), "v2.12.7")

    def test_la_version_nueva_siempre_es_mayor(self):
        self.assertEqual(elegir.nueva("2.12.7", "2.12.7"), "2.12.7.1")
        self.assertEqual(elegir.nueva("2.12.8", "2.12.7"), "2.12.8")
        self.assertEqual(elegir.nueva("2.12.10", "2.12.9"), "2.12.10")      # como números, no como texto
        self.assertEqual(elegir.nueva("2.12.7", "2.12.7.1"), "2.12.7.1.1")
        self.assertEqual(elegir.nueva("2.12.6", "2.12.7"), "2.12.7.1")
        with self.assertRaises(ValueError):
            elegir.nueva("2.12.x", "2.12.7")

    def test_desde_la_linea_de_comandos(self):
        r = subprocess.run([sys.executable, "-I", ELEGIR, "anterior", "2.12.7"], input=json.dumps(self.PUBLICACIONES), capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "v2.12.7"))
        r = subprocess.run([sys.executable, "-I", ELEGIR, "nueva", "2.12.7", "2.12.7"], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "2.12.7.1"))
        self.assertEqual(subprocess.run([sys.executable, "-I", ELEGIR, "otra"], capture_output=True, text=True).returncode, 2)

    def test_la_version_del_repositorio_se_entiende(self):
        with open(os.path.join(ROOT, "sentinel", "core.py"), encoding="utf-8") as f:
            linea = [ln for ln in f if ln.startswith("VERSION = ")][0]
        v = linea.split('"')[1]
        self.assertEqual(elegir.nueva(v, v), v + ".1")

    def test_solo_cuentan_los_cambios_de_integridad_en_rutas_de_sentinel(self):
        scan = {"fim": [{"path": "/opt/sentinel/sentinel/core.py", "kind": "modified"}, {"path": "/usr/bin/sentinel", "kind": "type"},
                        {"path": "/lib/systemd/system/sentinel-monitor.service", "kind": "modified"}, {"path": "/usr/lib/systemd/system/sentinel-scan.timer", "kind": "added"},
                        {"path": "/etc/systemd/system/sentinel-monitor.service", "kind": "added"}, {"path": "/usr/share/sentinel/paquete.json", "kind": "modified"},
                        {"path": "/etc/passwd", "kind": "modified"}, {"path": "/opt/sentinelx/a", "kind": "added"}, {"path": "/usr/share/sentinelx", "kind": "added"},
                        {"path": "/etc/sentinel/sentinel.conf", "kind": "modified"}, {"path": "/home/runner/.bashrc", "kind": "modified"}],
                "host": []}
        esperado = ["/etc/systemd/system/sentinel-monitor.service", "/lib/systemd/system/sentinel-monitor.service", "/opt/sentinel/sentinel/core.py",
                    "/usr/bin/sentinel", "/usr/lib/systemd/system/sentinel-scan.timer", "/usr/share/sentinel/paquete.json"]
        self.assertEqual(elegir.propios("aviso antes del JSON\n" + json.dumps(scan)), esperado)
        self.assertEqual(elegir.propios(json.dumps({"fim": [{"path": "/var/log/syslog"}], "host": []})), [])
        with self.assertRaises(ValueError):
            elegir.propios("sin json")
        r = subprocess.run([sys.executable, "-I", ELEGIR, "propios"], input=json.dumps(scan), capture_output=True, text=True)
        self.assertEqual(r.stdout.split(), esperado)


if __name__ == "__main__":
    unittest.main()
