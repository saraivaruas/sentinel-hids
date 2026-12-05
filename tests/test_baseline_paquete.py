"""«sentinel baseline paquete»: al actualizar el .deb se acepta SOLO lo que coincide con su manifiesto; nunca la configuración ni lo ajeno."""
import contextlib
import io
import os
import py_compile
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import Env, core
from sentinel import cli, fim, manifiesto

UNIDAD = "[Unit]\nDescription=Sentinel\n"
YO = (os.getuid(), os.getgid())


def escribir(raiz, rel, texto="x", modo=0o644):
    p = os.path.join(raiz, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(texto)
    os.chmod(p, modo)
    return p


def carpetas(raiz, *rels):
    for r in rels:
        p = os.path.join(raiz, r)
        os.makedirs(p, exist_ok=True)
        os.chmod(p, 0o755)


class Base(unittest.TestCase):
    def setUp(self):
        self.e = Env(); self.addCleanup(self.e.close)
        self.raiz = self.e.tree
        self.pkg = os.path.join(self.e.dir, "pkg"); os.makedirs(self.pkg)
        self.ruta_man = os.path.join(self.e.dir, "paquete.json")

    def referencia(self, *carpetas_vigiladas):
        self.e.cfg.set("fim", "paths", ",".join(os.path.join(self.raiz, c) for c in carpetas_vigiladas))
        self.f = fim.Fim(self.e.cfg, self.e.alerter, self.e.allow)
        self.f.init()

    def manifiesto(self, version=None):
        manifiesto.escribir(manifiesto.armar(self.pkg, version or core.VERSION), self.ruta_man)

    def aceptar(self, ruta=None):
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            r = cli._baseline_paquete(self.f, ruta or self.ruta_man, self.raiz, YO)
        return r, out.getvalue(), err.getvalue()

    def avisos(self):
        return sorted((r["kind"], r["path"][len(self.raiz):]) for r in self.f.scan())


class PuntaAPuntaTests(Base):
    def instalar(self, rel):
        """«dpkg desempaqueta»: copia del paquete al sistema."""
        origen, destino = os.path.join(self.pkg, rel), os.path.join(self.raiz, rel)
        os.makedirs(os.path.dirname(destino), exist_ok=True)
        if os.path.isdir(origen) and not os.path.islink(origen):
            os.makedirs(destino, exist_ok=True); os.chmod(destino, 0o755)
        elif os.path.islink(origen):
            if os.path.lexists(destino):
                os.remove(destino)
            os.symlink(os.readlink(origen), destino)
        else:
            shutil.copy2(origen, destino)

    def test_solo_siguen_avisando_lo_ajeno_lo_alterado_la_configuracion_y_el_enlace_malo(self):
        # paquete viejo
        for r in ("opt/sentinel/sentinel", "opt/sentinel/bin", "etc/sentinel", "lib/systemd/system", "etc/systemd/system/multi-user.target.wants", "etc/systemd/system/timers.target.wants"):
            carpetas(self.raiz, r)
        escribir(self.raiz, "opt/sentinel/sentinel/a.py", "v1")
        escribir(self.raiz, "opt/sentinel/sentinel/viejo.py", "viejo")
        escribir(self.raiz, "opt/sentinel/bin/sentinel", "#!/bin/sh\n", 0o755)
        escribir(self.raiz, "etc/sentinel/sentinel.conf", "[general]\n", 0o640)
        escribir(self.raiz, "lib/systemd/system/sentinel-monitor.service", UNIDAD)
        escribir(self.raiz, "etc/systemd/system/sentinel-monitor.service", UNIDAD)             # copia vieja de install.sh
        os.symlink("/lib/systemd/system/sentinel-monitor.service", os.path.join(self.raiz, "etc/systemd/system/multi-user.target.wants/sentinel-monitor.service"))
        self.referencia("opt/sentinel", "etc/sentinel", "etc/systemd/system", "lib/systemd/system")
        self.assertEqual(self.avisos(), [])
        # paquete nuevo: a.py cambia, nuevo.py llega, viejo.py se va, aparece una unidad y su carpeta de datos
        for r in ("opt/sentinel/sentinel", "opt/sentinel/bin", "etc/sentinel", "lib/systemd/system", "opt/sentinel/yara"):
            carpetas(self.pkg, r)
        escribir(self.pkg, "opt/sentinel/sentinel/a.py", "v2")
        escribir(self.pkg, "opt/sentinel/sentinel/nuevo.py", "nuevo")
        escribir(self.pkg, "opt/sentinel/yara/regla.yar", "regla")
        escribir(self.pkg, "opt/sentinel/bin/sentinel", "#!/bin/sh\n", 0o755)
        escribir(self.pkg, "lib/systemd/system/sentinel-monitor.service", UNIDAD + "# v2\n")
        escribir(self.pkg, "lib/systemd/system/sentinel-scan.timer", UNIDAD)
        self.manifiesto()
        for rel in ("opt/sentinel/sentinel/a.py", "opt/sentinel/sentinel/nuevo.py", "opt/sentinel/yara", "opt/sentinel/yara/regla.yar", "lib/systemd/system/sentinel-monitor.service", "lib/systemd/system/sentinel-scan.timer"):
            self.instalar(rel)
        os.remove(os.path.join(self.raiz, "opt/sentinel/sentinel/viejo.py"))
        os.remove(os.path.join(self.raiz, "etc/systemd/system/sentinel-monitor.service"))     # lo que hace el postinst
        # y además, a espaldas del paquete
        ajeno = escribir(self.raiz, "opt/sentinel/sentinel/sitecustomize.py", "import os")
        with open(os.path.join(self.raiz, "opt/sentinel/bin/sentinel"), "a") as fh:
            fh.write("# alterado\n")
        with open(os.path.join(self.raiz, "etc/sentinel/sentinel.conf"), "a") as fh:
            fh.write("[allow]\n")
        os.symlink("/lib/systemd/system/sentinel-scan.timer", os.path.join(self.raiz, "etc/systemd/system/timers.target.wants/sentinel-scan.timer"))      # el bueno
        os.symlink("/tmp/malo.timer", os.path.join(self.raiz, "etc/systemd/system/multi-user.target.wants/sentinel-scan.timer"))                          # el malo
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1, salida)
        self.assertIn("no se aceptó (se sigue vigilando): " + os.path.join(self.raiz, "opt/sentinel/bin/sentinel") + " — no coincide con el paquete", salida)
        self.assertIn("multi-user.target.wants/sentinel-scan.timer — enlace de servicio", salida)
        self.assertNotIn(ajeno, salida)                                       # lo ajeno no es del paquete: no se nombra, solo sigue avisando
        self.assertEqual(self.avisos(), [("added", "/etc/systemd/system/multi-user.target.wants/sentinel-scan.timer"),
                                         ("added", "/opt/sentinel/sentinel/sitecustomize.py"),
                                         ("modified", "/etc/sentinel/sentinel.conf"),
                                         ("modified", "/opt/sentinel/bin/sentinel")])

    def test_sin_nada_raro_sale_con_0_y_no_queda_ningun_aviso(self):
        carpetas(self.raiz, "opt/sentinel/sentinel", "etc/sentinel")
        escribir(self.raiz, "opt/sentinel/sentinel/a.py", "v1")
        self.referencia("opt/sentinel", "etc/sentinel")
        carpetas(self.pkg, "opt/sentinel/sentinel", "etc/sentinel")
        escribir(self.pkg, "opt/sentinel/sentinel/a.py", "v2")
        escribir(self.pkg, "opt/sentinel/sentinel/b.py", "nuevo")
        self.manifiesto()
        self.instalar("opt/sentinel/sentinel/a.py"); self.instalar("opt/sentinel/sentinel/b.py")
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 0, salida)
        self.assertIn("Aceptados ", salida); self.assertNotIn("no se aceptó", salida)
        self.assertEqual(self.avisos(), [])


class ReglasTests(Base):
    def preparar(self):
        carpetas(self.raiz, "opt/sentinel/sentinel", "etc/sentinel")
        self.a = escribir(self.raiz, "opt/sentinel/sentinel/a.py", "v1")
        escribir(self.raiz, "etc/sentinel/sentinel.conf", "c1", 0o640)
        self.referencia("opt/sentinel", "etc/sentinel")
        carpetas(self.pkg, "opt/sentinel/sentinel", "etc/sentinel")
        # otro tamaño a propósito: con el mismo tamaño, si la referencia y el cambio caen en el mismo tic del reloj de archivos
        # (fecha, ctime e inodo iguales), la revisión no recalcula la huella y el cambio no se ve (pasaba en la CI)
        escribir(self.pkg, "opt/sentinel/sentinel/a.py", "v2, la nueva")
        shutil.copy2(os.path.join(self.pkg, "opt/sentinel/sentinel/a.py"), self.a)

    def aviso_de_a(self):
        return ("modified", "/opt/sentinel/sentinel/a.py") in self.avisos()

    def test_version_distinta_no_acepta_nada(self):
        self.preparar(); self.manifiesto("0.0.1")
        r, _, err = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("versión 0.0.1", err)
        self.assertTrue(self.aviso_de_a())

    def test_manifiesto_roto_o_ausente_no_acepta_nada(self):
        self.preparar()
        for contenido in (None, "{roto", '{"version": "%s"}' % core.VERSION):
            if contenido is not None:
                with open(self.ruta_man, "w") as f:
                    f.write(contenido)
            r, _, err = self.aceptar()
            self.assertEqual(r, 1, contenido); self.assertIn("manifiesto", err)
            self.assertTrue(self.aviso_de_a())

    def test_sin_referencia_previa_lo_dice_y_sale_con_1(self):
        self.preparar(); self.manifiesto()
        os.remove(self.f.path)
        r, _, err = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("referencia", err)
        self.assertFalse(os.path.exists(self.f.path))                      # y no la crea

    def test_otro_modo_no_se_acepta(self):
        self.preparar(); self.manifiesto()
        os.chmod(self.a, 0o666)
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("a.py — otro modo", salida)
        self.assertTrue(self.aviso_de_a())

    def test_otro_dueno_no_se_acepta(self):
        self.preparar(); self.manifiesto()
        man = manifiesto.leer(self.ruta_man)
        aceptar, rechazados = manifiesto.que_aceptar(man, self.f.load()["files"], self.raiz, dueno=(YO[0] + 1, YO[1]))
        self.assertEqual(aceptar, [])
        self.assertTrue(rechazados and all(m == "otro dueño" for _, m in rechazados))

    def test_nunca_se_acepta_la_configuracion_aunque_este_en_el_manifiesto(self):
        self.preparar()
        escribir(self.pkg, "etc/sentinel/sentinel.conf", "c1", 0o640)
        self.manifiesto()
        man = manifiesto.leer(self.ruta_man)
        self.assertIn("/etc/sentinel", man["entradas"]); self.assertIn("/etc/sentinel/sentinel.conf", man["entradas"])
        with open(os.path.join(self.raiz, "etc/sentinel/sentinel.conf"), "w") as f:
            f.write("c1")                                                   # idéntica al manifiesto
        aceptar, rechazados = manifiesto.que_aceptar(man, self.f.load()["files"], self.raiz)
        self.assertFalse([p for p in aceptar + [r for r, _ in rechazados] if "/etc/sentinel" in p])
        with open(os.path.join(self.raiz, "etc/sentinel/sentinel.conf"), "w") as f:
            f.write("cambiada")
        r, _, _ = self.aceptar()
        self.assertEqual(r, 0)
        self.assertIn(("modified", "/etc/sentinel/sentinel.conf"), self.avisos())

    def test_una_ruta_del_manifiesto_que_falta_se_rechaza_y_una_vieja_se_acepta_borrada(self):
        self.preparar()
        viejo = escribir(self.raiz, "opt/sentinel/sentinel/viejo.py", "v")
        self.f.accept([viejo], exacto=True)
        os.remove(viejo); os.remove(self.a)
        self.manifiesto()
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("a.py — falta", salida)
        self.assertNotIn("viejo.py", salida)
        self.assertNotIn(viejo, self.f.load()["files"])                    # el borrado de lo viejo sí se aceptó
        self.assertIn(self.a, self.f.load()["files"])                      # pero el que el paquete trae y falta sigue pendiente

    def test_mas_de_20_rechazos_se_resumen(self):
        self.preparar()
        for i in range(25):
            escribir(self.pkg, f"opt/sentinel/sentinel/m{i}.py", "ok")
        self.manifiesto()                                                  # ninguno está instalado: todos faltan
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1)
        self.assertEqual(salida.count("no se aceptó (se sigue vigilando)"), 20)
        self.assertIn("y 5 más", salida)

    def test_sin_aceptar_nada_no_se_acepta_todo_por_error(self):
        self.preparar(); self.manifiesto("0.0.1")
        with mock.patch.object(self.f, "accept") as acepta:
            self.aceptar()
        acepta.assert_not_called()


class CacheTests(Base):
    def test_pyc_verificado_se_acepta_y_uno_alterado_no(self):
        carpetas(self.raiz, "opt/sentinel/sentinel")
        self.referencia("opt/sentinel")
        carpetas(self.pkg, "opt/sentinel/sentinel")
        for n in ("bueno", "malo"):
            fuente = escribir(self.pkg, f"opt/sentinel/sentinel/{n}.py", f"X = '{n}'\n")
            shutil.copy2(fuente, os.path.join(self.raiz, f"opt/sentinel/sentinel/{n}.py"))
        self.manifiesto()
        cache = os.path.join(self.raiz, "opt/sentinel/sentinel/__pycache__"); os.makedirs(cache); os.chmod(cache, 0o755)
        for n in ("bueno", "malo"):
            fuente = os.path.join(self.raiz, f"opt/sentinel/sentinel/{n}.py")
            py_compile.compile(fuente, cfile=os.path.join(cache, f"{n}.cpython-38.pyc"), dfile=fuente, doraise=True)
        with open(os.path.join(self.raiz, "opt/sentinel/sentinel/malo.py"), "w") as f:       # su caché ya no es la de su código... y el .py tampoco es el del paquete
            f.write("X = 'otro'\n")
        shutil.copy2(os.path.join(self.pkg, "opt/sentinel/sentinel/malo.py"), os.path.join(self.raiz, "opt/sentinel/sentinel/malo.py"))
        py_compile.compile(os.path.join(self.raiz, "opt/sentinel/sentinel/bueno.py"), cfile=os.path.join(cache, "ajeno.cpython-38.pyc"), dfile="otro.py", doraise=True)
        with open(os.path.join(cache, "malo.cpython-38.pyc"), "r+b") as f:                    # alterado: otro código con la misma cabecera
            f.seek(-3, os.SEEK_END); f.write(b"zzz")
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1, salida)
        veredicto = {(k, os.path.basename(p)) for k, p in self.avisos()}
        self.assertNotIn(("added", "bueno.cpython-38.pyc"), veredicto)
        self.assertIn(("added", "malo.cpython-38.pyc"), veredicto)
        self.assertIn(("added", "ajeno.cpython-38.pyc"), veredicto)
        self.assertNotIn(("added", "__pycache__"), veredicto)                 # la carpeta, de root y cerrada a otros, sí
        self.assertIn("malo.cpython-38.pyc — caché de Python", salida)

    def test_la_cache_vieja_que_python_aun_no_recompilo_no_es_un_rechazo(self):
        """Al actualizar, los .pyc de la versión anterior siguen ahí hasta que Python importa su módulo: si no cambiaron desde la
        referencia, no se aceptan ni se rechazan (la vigilancia verifica la caché nueva cuando aparezca). Uno alterado sí se rechaza."""
        carpetas(self.raiz, "opt/sentinel/sentinel"); cache = os.path.join(self.raiz, "opt/sentinel/sentinel/__pycache__"); os.makedirs(cache); os.chmod(cache, 0o755)
        for n in ("a", "b", "c"):
            fuente = escribir(self.raiz, f"opt/sentinel/sentinel/{n}.py", f"X = '{n}1'\n")
            py_compile.compile(fuente, cfile=os.path.join(cache, f"{n}.cpython-38.pyc"), dfile=fuente, doraise=True)
        self.referencia("opt/sentinel")
        carpetas(self.pkg, "opt/sentinel/sentinel")
        for n in ("a", "b", "c"):                                                  # la versión nueva cambia los tres módulos
            shutil.copy2(escribir(self.pkg, f"opt/sentinel/sentinel/{n}.py", f"X = '{n}2'\n"), os.path.join(self.raiz, f"opt/sentinel/sentinel/{n}.py"))
        self.manifiesto()
        a = os.path.join(self.raiz, "opt/sentinel/sentinel/a.py")
        py_compile.compile(a, cfile=os.path.join(cache, "a.cpython-38.pyc"), dfile=a, doraise=True)       # «sentinel» ya importó a.py
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 0, salida); self.assertNotIn("caché de Python", salida)                       # b.pyc y c.pyc: viejas pero intactas
        with open(os.path.join(cache, "c.cpython-38.pyc"), "r+b") as f:                                  # alguien altera una caché vieja
            f.seek(-3, os.SEEK_END); f.write(b"zzz")
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("c.cpython-38.pyc — caché de Python", salida); self.assertNotIn("b.cpython-38.pyc", salida)

    def test_carpeta_de_cache_abierta_a_escritura_no_se_acepta_ni_nada_de_dentro(self):
        carpetas(self.raiz, "opt/sentinel/sentinel")
        self.referencia("opt/sentinel")
        carpetas(self.pkg, "opt/sentinel/sentinel")
        fuente = escribir(self.pkg, "opt/sentinel/sentinel/a.py", "X = 1\n")
        shutil.copy2(fuente, os.path.join(self.raiz, "opt/sentinel/sentinel/a.py"))
        self.manifiesto()
        cache = os.path.join(self.raiz, "opt/sentinel/sentinel/__pycache__"); os.makedirs(cache); os.chmod(cache, 0o777)
        destino = os.path.join(self.raiz, "opt/sentinel/sentinel/a.py")
        py_compile.compile(destino, cfile=os.path.join(cache, "a.cpython-38.pyc"), dfile=destino, doraise=True)
        r, salida, _ = self.aceptar()
        self.assertEqual(r, 1); self.assertIn("__pycache__ — carpeta de cachés", salida)
        self.assertIn(("added", "/opt/sentinel/sentinel/__pycache__"), self.avisos())


class PinTests(unittest.TestCase):
    def test_el_parser_acepta_paquete_y_manifiesto(self):
        vistos = []
        with mock.patch.object(cli, "cmd_baseline", lambda a: vistos.append(a) or 0), mock.patch.object(cli, "gate", return_value=None):
            cli.main(["baseline", "paquete", "--manifiesto", "/x/m.json"])
            cli.main(["baseline", "paquete"])
        self.assertEqual((vistos[0].action, vistos[0].manifiesto), ("paquete", "/x/m.json"))
        self.assertIsNone(vistos[1].manifiesto)


if __name__ == "__main__":
    unittest.main()
