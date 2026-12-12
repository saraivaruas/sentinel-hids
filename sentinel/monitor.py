"""Monitor principal (servicio): une todos los detectores. Corre como administrador para poder bloquear y leer archivos protegidos."""
from __future__ import annotations

import fnmatch
import ipaddress
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time

from . import authwatch, core, endurecer, fsevents, heartbeat, kqueue_mac, weblogs, firewall, fim, pin, honeypot, hostcheck, intel as intel_mod, packets, plataforma, update


PROFUNDA_CADA = 86400        # una revisión profunda al día
PROFUNDA_MARGEN = 600        # tras arrancar, una revisión profunda atrasada espera 10 min: deja pasar el arranque del equipo (discos, red, servicios) y aun así corre antes de que el portátil se apague
PROFUNDA_REINTENTO = 3600    # si una revisión profunda falla, se reintenta en una hora
GRACIA_PARADA = 3.0          # al detener el servicio, systemd cierra a la vez inotifywait y journalctl: antes de tomar su cierre por una caída se espera la orden de detenerse
LISTO_PLAZO = 120.0         # relevo de vigilantes: lo más que se espera a que el nuevo avise «listo» (inotifywait -r en un árbol enorme tarda en poner sus watches).
                             # Pasado el plazo se da por listo (otra versión de inotifywait que no escribe «Watches established.»): un hueco corto es mejor que un viejo que nunca se suelta

def ruta_del_evento(linea: str) -> str:
    """Ruta de una línea de inotifywait. Con «--format %w%f», un evento sobre la propia carpeta (un chmod en /etc/sudoers.d) llega como
    «/etc/sudoers.d/», con barra final: sin quitarla no coincide con la referencia y se tomaría por una carpeta nueva."""
    ruta = linea.rstrip("\n")
    return (ruta.rstrip("/") or "/") if ruta else ruta


class VigilanteInotify:
    """Un inotifywait en marcha: `listo` se activa con «Watches established.» y `fin` cuando el proceso terminó y se leyó todo lo que dijo."""

    def __init__(self, proc):
        self.proc = proc
        self.listo = threading.Event()
        self.fin = threading.Event()

    def detener(self) -> None:
        try:
            self.proc.terminate()
        except OSError:
            pass


class ParteVigilante:
    """Un vigilante que corre en su hilo: `listo` cuando ya vigila, `fin` cuando el hilo terminó y `fallo` con la excepción si la hubo."""

    def __init__(self):
        self.listo = threading.Event()
        self.fin = threading.Event()
        self.fallo: list[BaseException] = []


class Monitor:
    def __init__(self, cfg=None):
        self.cfg = cfg or core.load_config()
        self.alerter = core.Alerter(self.cfg)
        self.allow = core.Allow(self.cfg)
        self.intel = intel_mod.Intel(self.cfg)
        self.banner = core.Banner(self.cfg, self.alerter, self.allow, self.intel)
        self.fim = fim.Fim(self.cfg, self.alerter, self.allow)
        self.host = hostcheck.HostCheck(self.cfg, self.alerter, self.allow)
        self.auth = authwatch.AuthWatch(self.cfg, self.alerter, self.allow, self.banner, self.intel)
        self.pkts = packets.PacketWatcher(self.cfg, self.alerter, self.allow, self.banner, self.intel)
        self.web = weblogs.WebWatch(self.cfg, self.alerter, self.allow, self.banner, self.intel)
        self.stop = threading.Event()
        self.q: queue.Queue = queue.Queue()
        self.threads: list[threading.Thread] = []
        self.procs: list[subprocess.Popen] = []
        self._pulsos: dict[str, tuple[float, int]] = {}      # hilo vigilado -> (último avance, múltiplo del límite que se le tolera)
        self._reloj = time.monotonic                         # monotónico: no cuenta el equipo dormido, así que suspender no da falsos avisos
        self._salir = os._exit                               # las pruebas lo cambian
        self._espera_aviso = 20.0
        self._vigiladas: set[str] | None = None              # raíces que inotify vigila hoy (None: no se usa inotify)
        self._generacion = 0                                 # sube cada vez que hay que relanzar los vigilantes con otras raíces
        self._cierre_raices = threading.Lock()
        self.vigilancia = ""                                 # cómo se vigila en vivo, para el aviso de inicio (vacío: inotify)
        self._arranque_fs = threading.Event()                # FSEvents ya arrancó o ya se cayó al sondeo
        self._fs_caido = False
        self._sondeo_activo = False
        self._relevo: dict[str, object] = {}                 # vigilante viejo pendiente de soltar (por ciclo): función que lo detiene. Se suelta cuando el nuevo avisa que está listo
        self._cierre_relevo = threading.Lock()
        self._nuevas: list[tuple[int, str]] = []             # (generación, raíz) de las raíces que aparecieron: se vuelven a encolar cuando el vigilante nuevo queda listo
        self._gen_viva: dict[str, int] = {}                  # ciclo -> generación con que arrancó su vigilante activo
        self._plazo_listo = LISTO_PLAZO
        self._kq_avisado = False                             # el aviso de que kqueue no sirve sale una sola vez

    # ---------- latido: permite saber si Sentinel sigue vivo
    def heartbeat(self) -> None:
        core.atomic_write_json(os.path.join(core.state_dir(), "heartbeat.json"), {"epoch": core.now(), "pid": os.getpid(), "version": core.VERSION}, 0o644)

    # ---------- señuelos
    @staticmethod
    def _es_este_equipo(ip: str) -> bool:
        try:
            return ipaddress.ip_address(str(ip).split("%")[0].strip("[]")).is_loopback
        except ValueError:
            return False

    def on_decoy(self, rec: dict) -> None:
        ip, port = rec.get("ip", "?"), rec.get("port")
        if self._es_este_equipo(ip):
            # Lo que se conecta desde 127.0.0.1 es un programa de este mismo equipo (una auditoría con nmap, por ejemplo), no alguien de afuera:
            # queda anotado, pero sin alarma, sin expediente y sin intentar bloquear.
            self.alerter.emit("info", "decoy", "toque", f"Un programa de este mismo equipo se conectó al puerto señuelo {port} (por ejemplo, una auditoría de red con nmap)", key=f"decoy:{ip}:{port}:{int(core.now() // 3600)}", ip=ip, port=port)
            return
        self.alerter.emit("high", "decoy", "toque", f"{ip} se conectó al puerto señuelo {port} (nadie legítimo lo usa)" + (f"; envió: {rec['preview']!r}" if rec.get("preview") else "") + self.allow.nota_proteccion(ip, claro=True), key=f"decoy:{ip}:{port}:{int(core.now() // 600)}", ip=ip, port=port)
        if not self.allow.sin_expediente(ip, "senuelo"):          # la red local avisa, pero no genera expediente; una IP de tu lista sí
            self.intel.attempt(ip, "senuelo", port=port, proto="tcp", detail=rec.get("preview", ""))
        self.banner.ban(ip, f"tocó el señuelo {port}", claro=True)

    # ---------- vigilancia de tiempo: si un hilo clave deja de avanzar, el monitor avisa y se reinicia
    NOMBRES_PULSO = {"bucle": "el bucle principal", "consume": "la vigilancia en vivo de archivos"}

    def _marcar(self, nombre: str, factor: int = 1) -> None:
        """Anota que el hilo `nombre` sigue avanzando. `factor` multiplica el límite para tareas largas legítimas (revisión profunda)."""
        self._pulsos[nombre] = (self._reloj(), factor)

    def _trabados(self) -> list[str]:
        """Hilos vigilados que llevan más del límite sin marcar avance. Sin E/S ni candados: es lo único que hace el vigilante."""
        limite = self.cfg.getint("general", "stall_minutes", fallback=30) * 60
        if limite <= 0:
            return []
        ahora = self._reloj()
        return sorted(n for n, (t, f) in list(self._pulsos.items()) if ahora - t > limite * f)

    def _abortar(self, trabados: list[str]) -> None:
        """Avisa (con tope de tiempo: el alertador puede ser justo lo que está trabado) y termina el proceso con error para que systemd/launchd lo arranquen de nuevo."""
        quien = " y ".join(self.NOMBRES_PULSO.get(n, n) for n in trabados)
        msg = f"El monitor de Sentinel se trabó en {quien} (sin avanzar hace más de {self.cfg.getint('general', 'stall_minutes', fallback=30)} min); se reinicia"
        print(f"sentinel monitor: {msg}", file=sys.stderr, flush=True)

        def avisar():
            try:
                self.alerter.emit("critical", "monitor", "trabado", msg, key=f"mon:trabado:{int(core.now())}")
            except Exception:
                pass
        t = threading.Thread(target=avisar, daemon=True)
        t.start()
        t.join(self._espera_aviso)
        self._salir(70)

    def _vigilante_tiempo(self, cada: float = 30.0) -> None:
        while not self.stop.wait(cada):
            trabados = self._trabados()
            if trabados:
                self._abortar(trabados)
                return

    # ---------- vigilante en vivo
    def _lanzar_inotify(self, args: list[str], keep) -> "VigilanteInotify":
        """Lanza un inotifywait y vuelve en seguida (no bloquea): un hilo lee los eventos de stdout y otro el stderr, donde
        «Watches established.» avisa que ya vigila (por eso va SIN «-q»: con él ese mensaje no sale). El vigilante se retira solo al terminar."""
        cmd = ["inotifywait", "-m", "-e", "close_write,create,delete,move,attrib", "--format", "%w%f", *args]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="surrogateescape")
        v = VigilanteInotify(p)
        self.procs.append(p)

        def leer_eventos() -> None:
            try:
                for ln in p.stdout:  # type: ignore[union-attr]
                    path = ruta_del_evento(ln)
                    if path and keep(path):
                        self.q.put(path)
            finally:
                p.wait()                 # inotifywait terminó: el ciclo lo nota y «_guard» lo vuelve a arrancar
                if p in self.procs:
                    self.procs.remove(p)
                v.fin.set()

        def leer_mensajes() -> None:     # siempre se vacía: si el tubo se llena, inotifywait se bloquearía
            for ln in p.stderr:  # type: ignore[union-attr]
                if "Watches established" in ln:
                    v.listo.set()
        threading.Thread(target=leer_eventos, daemon=True).start()
        threading.Thread(target=leer_mensajes, daemon=True).start()
        return v

    def _esperar_listo(self, v) -> bool:
        """¿El vigilante nuevo ya vigila? Espera su aviso; falso si murió antes o el monitor se detiene. Con el plazo `_plazo_listo` se da por listo."""
        limite = time.monotonic() + self._plazo_listo
        while not (v.listo.is_set() or v.fin.is_set() or self.stop.is_set()):
            if time.monotonic() >= limite:
                return True
            v.listo.wait(0.25)
        return v.listo.is_set() and not self.stop.is_set()

    # ---------- relevo: el vigilante nuevo arranca con el viejo aún activo, y solo cuando avisa «listo» se suelta el viejo (sin hueco sin vigilancia)
    def _listo_nuevo(self, que: str, gen: int) -> None:
        """El vigilante nuevo de `que` ya vigila: suelta al viejo y vuelve a encolar las raíces que aparecieron desde que el viejo arrancó
        (lo que cambió dentro de ellas antes de este momento no lo veía nadie)."""
        with self._cierre_relevo:
            viejo = self._relevo.pop(que, None)
            previa = self._gen_viva.get(que)
            self._gen_viva[que] = gen
            repetir = sorted({r for g, r in self._nuevas if previa is not None and g > previa})
        if viejo:
            viejo()
        for r in repetir:
            self.q.put(r)

    def _dejar_relevo(self, que: str, detener) -> None:
        """El ciclo `que` termina para relanzarse sin parar su vigilante: lo detendrá el ciclo siguiente cuando el suyo esté listo."""
        with self._cierre_relevo:
            anterior = self._relevo.get(que)
            self._relevo[que] = detener
        if anterior:
            anterior()                   # (no debería haber otro pendiente: nunca queda un vigilante sin dueño)

    def _soltar_relevos(self) -> None:
        """Detiene todos los vigilantes pendientes (al parar el monitor)."""
        with self._cierre_relevo:
            pendientes, self._relevo = list(self._relevo.values()), {}
        for detener in pendientes:
            try:
                detener()
            except Exception:
                pass

    def _sondeo(self, keep) -> None:
        """Vigilancia en vivo sin inotify (macOS): cada pocos segundos compara los metadatos de lo vigilado y encola lo que cambió."""
        prev = None
        while not self.stop.is_set():
            try:
                cambios, prev = fim.cambios_rapidos(self.fim.roots(), self.fim.excludes, prev, self.fim.max_files, self.fim.codigo)
                for p in sorted(cambios):
                    if keep(p):
                        self.q.put(p)
            except Exception as e:
                self.alerter.emit("low", "monitor", "error", f"El sondeo de archivos falló ({type(e).__name__})", key="mon:err:sondeo")
            self.stop.wait(max(1, self.cfg.getint("fim", "poll_seconds", fallback=10)))

    def _arrancar_sondeo(self, ok) -> None:
        """Pone en marcha el sondeo (una sola vez) y anota cómo se vigila para el aviso de inicio."""
        if self._sondeo_activo:
            return
        self._sondeo_activo = True
        self.vigilancia = f"sondeo cada {max(1, self.cfg.getint('fim', 'poll_seconds', fallback=10))} s"
        threading.Thread(target=self._sondeo, args=(ok,), daemon=True).start()

    def _caer_al_sondeo(self, ok, motivo: str) -> None:
        """FSEvents no sirve: se vigila con el sondeo de siempre y se avisa (una sola vez, clave fija)."""
        self._fs_caido = True
        self._arrancar_sondeo(ok)
        try:
            self.alerter.emit("low", "monitor", "fsevents", f"{motivo}; Sentinel vigila los archivos con sondeo cada {max(1, self.cfg.getint('fim', 'poll_seconds', fallback=10))} s", key="mon:fsevents:sondeo")
        finally:
            self._arranque_fs.set()

    def _parte(self, fn) -> "ParteVigilante":
        """Corre `fn(listo)` (un vigilante que bloquea) en un hilo propio y vuelve en seguida."""
        parte = ParteVigilante()

        def correr() -> None:
            try:
                fn(parte.listo.set)
            except BaseException as e:
                parte.fallo.append(e)
            finally:
                parte.fin.set()
        threading.Thread(target=correr, daemon=True).start()
        return parte

    def _avisar_kqueue(self, motivo: str) -> None:
        """kqueue no sirve (o se cayó): FSEvents sigue con las carpetas, y los archivos sueltos quedan cubiertos por la revisión completa
        (cada 15 min). Un solo aviso, con clave fija: no se repite en cada relevo."""
        if self._kq_avisado:
            return
        self._kq_avisado = True
        self.alerter.emit("low", "monitor", "kqueue", f"{motivo}; los archivos sueltos (como ~/.zshrc) se revisan solo con la revisión completa de integridad cada 15 min", key="mon:kqueue:fallo")

    def _ciclo_fsevents(self, ok) -> str | None:
        """Una vida de la vigilancia de macOS: un stream de FSEvents para las carpetas raíz y kqueue para los archivos sueltos (las raíces se leen
        en cada arranque). Devuelve «cambio» si hay que relanzarla a propósito (raíces nuevas o una raíz movida) y False si FSEvents no pudo
        funcionar: ya se vigila con el sondeo (que también cubre los archivos sueltos, así que kqueue no se usa en ese caso).

        Relevo: cada vigilante corre en un hilo propio, así el ciclo puede devolver «cambio» con la vida vieja todavía activa; la detiene el
        ciclo siguiente cuando la suya avisa que arrancó (sin hueco sin vigilancia). Si kqueue falla se avisa una vez y FSEvents sigue."""
        if self._fs_caido:
            return False
        gen = self._generacion
        plan = fsevents.Plan(self.fim.roots())
        if not (plan.vigiladas or plan.kqueue):
            self._arranque_fs.set()
            self.stop.wait(30)                               # no hay nada que vigilar hoy: se espera a que vuelva
            return "cambio"
        relanzar, parar = threading.Event(), threading.Event()

        def seguir() -> bool:
            return not (self.stop.is_set() or parar.is_set())

        def entregar(eventos) -> None:
            cambiadas, revisar, raiz = plan.clasificar(eventos)
            for p in cambiadas:
                if ok(p):
                    self.q.put(p)
            for p in revisar:                                # se perdieron eventos: esa raíz se revisa entera
                self.q.put(p)
            if raiz:
                relanzar.set()

        def entregar_archivos(rutas) -> None:                # kqueue entrega rutas declaradas: no hay nada que traducir
            for p in rutas:
                if ok(p):
                    self.q.put(p)
        fs = self._parte(lambda listo: fsevents.vigilar(plan.vigiladas, entregar, seguir, listo=listo)) if plan.vigiladas else None
        kq = None
        if plan.kqueue:
            if kqueue_mac.disponible():
                kq = self._parte(lambda listo: kqueue_mac.vigilar_archivos(plan.kqueue, entregar_archivos, seguir, listo=listo))
            else:
                self._avisar_kqueue("kqueue no está disponible en este equipo")
        relevado = False
        try:
            limite = time.monotonic() + self._plazo_listo
            while not self.stop.is_set() and time.monotonic() < limite and not all(x.listo.is_set() or x.fin.is_set() for x in (fs, kq) if x):
                self.stop.wait(0.05)                         # el arranque es cosa de milisegundos
            if fs and fs.fallo and not fs.listo.is_set():
                if self._relevo.get("fsevents"):             # había una vida vieja vigilando: se queda, y el _guard reintenta
                    raise fs.fallo[0]
                e = fs.fallo[0]
                self._caer_al_sondeo(ok, f"FSEvents no pudo arrancar ({e if isinstance(e, OSError) else f'{type(e).__name__}: {e}'})")
                return False
            if kq and not kq.listo.is_set() and kq.fin.is_set():
                e = kq.fallo[0] if kq.fallo else None
                self._avisar_kqueue("kqueue no pudo arrancar" + (f" ({e if isinstance(e, OSError) else f'{type(e).__name__}: {e}'})" if e else ""))
                kq = None
            principal = fs or kq
            if principal is not None and principal.listo.is_set():
                self.vigilancia = "FSEvents y kqueue" if fs and kq else ("FSEvents" if fs else "kqueue")
                self._arranque_fs.set()
                self._listo_nuevo("fsevents", gen)
                while not principal.fin.wait(1):
                    if self.stop.is_set():
                        return None
                    if relanzar.is_set() or self._generacion != gen:
                        self._dejar_relevo("fsevents", parar.set)
                        relevado = True
                        return "cambio"
                    if kq and kq.fin.is_set():               # kqueue se cayó con la vida en marcha: FSEvents sigue
                        self._avisar_kqueue("kqueue dejó de vigilar" + (f" ({type(kq.fallo[0]).__name__})" if kq.fallo else ""))
                        kq = None
            elif principal is None:                          # solo había archivos sueltos y kqueue no sirve: se espera y se reintenta
                self._arranque_fs.set()
                self.stop.wait(30)
                return "cambio"
            if principal is not None and principal.fallo:    # falló con el vigilante ya andando: lo cuenta el _guard
                raise principal.fallo[0]
            self._revisar_raices()                           # si terminó porque las raíces cambiaron, no es una caída
            return "cambio" if relanzar.is_set() or self._generacion != gen else None
        finally:
            if not relevado:
                parar.set()                                  # murió, no llegó a estar listo o el monitor se detiene (una vida vieja pendiente sigue vigilando)
            if self.stop.is_set():
                self._soltar_relevos()
                for x in (fs, kq):
                    if x:
                        x.fin.wait(3)                        # que se cierre limpio antes de salir

    def live_fim(self) -> bool:
        ex = self.fim.excludes

        def ok(path: str) -> bool:
            excluida = any(fnmatch.fnmatch(path, x) for x in ex) and not self.fim.codigo(path, os.path.isdir(path))
            return not excluida and not self.allow.path_ignored(path) and not path.endswith((".swp", ".swx", "~", ".tmp"))

        if not shutil.which("inotifywait"):
            if not plataforma.ES_MAC:
                return False
            if not self.cfg.getboolean("fim", "fsevents", fallback=True):
                self._arrancar_sondeo(ok)                    # el usuario lo apagó: no hay aviso
            elif not fsevents.disponible():
                self._caer_al_sondeo(ok, "FSEvents no está disponible en este equipo")
            else:
                self._vigiladas = set(self.fim.roots())
                self.vigilancia = "FSEvents"
                threading.Thread(target=self._guard, args=("de archivos en vivo (FSEvents)", lambda: self._ciclo_fsevents(ok)), daemon=True).start()
                self._arranque_fs.wait(5)                    # que el aviso de inicio diga la verdad: si FSEvents falla al arrancar, ya habrá caído al sondeo
            threading.Thread(target=self._consume, daemon=True).start()
            return True
        self._vigiladas = set(self.fim.roots())

        def planes() -> tuple[list[str], set[str], list[str]]:
            roots = self.fim.roots()
            dirs = [r for r in roots if os.path.isdir(r) and not os.path.islink(r)]
            files = {r for r in roots if r not in dirs}
            return dirs, files, sorted({os.path.dirname(f) for f in files})

        def ciclo(que) -> str | None:
            """Una vida del vigilante: las raíces se leen en cada arranque, así los vigilantes relanzados ven las que aparecieron después.
            Relevo: si cambian las raíces, este ciclo termina SIN detener su inotifywait; lo detiene el ciclo siguiente cuando el suyo avisa que ya vigila."""
            gen = self._generacion
            dirs, files, parents = planes()
            args, keep = (["-r", *dirs], ok) if que == "dirs" else (parents, lambda p: p in files and ok(p))
            if not (dirs if que == "dirs" else parents):
                self.stop.wait(30)                       # no hay nada que vigilar hoy (se borró la carpeta): se espera a que vuelva
                return "cambio"
            v = self._lanzar_inotify(args, keep)
            relevado = False
            try:
                if self._esperar_listo(v):
                    self._listo_nuevo(que, gen)
                    while not v.fin.wait(1):
                        if self.stop.is_set():
                            return None
                        if self._generacion != gen:
                            self._dejar_relevo(que, v.detener)
                            relevado = True
                            return "cambio"
                self._revisar_raices()                   # si inotifywait terminó porque las raíces cambiaron, no es una caída
                return "cambio" if self._generacion != gen else None
            finally:
                if not relevado:
                    v.detener()                          # murió, no llegó a estar listo o el monitor se detiene (si el viejo sigue pendiente, sigue vigilando)
                if self.stop.is_set():
                    self._soltar_relevos()

        for que in ("dirs", "archivos"):
            threading.Thread(target=self._guard, args=("de archivos en vivo (si se repite, revisa fs.inotify.max_user_watches)", lambda q=que: ciclo(q)), daemon=True).start()
        threading.Thread(target=self._consume, daemon=True).start()
        return True

    def _revisar_raices(self) -> None:
        """Si aparecieron o desaparecieron raíces vigiladas (un /etc/sudoers.d que se crea después, una carpeta web borrada), sube la
        generación (los ciclos de inotify o de FSEvents lo notan y relevan su vigilante por uno con las raíces de hoy, sin detener el viejo antes de
        tiempo) y manda a revisar las nuevas. Con el sondeo (macOS) no hace nada: ya las relee."""
        if self._vigiladas is None:
            return
        with self._cierre_raices:
            actuales = set(self.fim.roots())
            if actuales == self._vigiladas:
                return
            nuevas = sorted(actuales - self._vigiladas)
            self._vigiladas = actuales
            self._generacion += 1
            self._nuevas = (self._nuevas + [(self._generacion, r) for r in nuevas])[-1000:]
        for r in nuevas:
            self.q.put(r)                                # lo que trae la raíz nueva se compara con la referencia como cualquier cambio
        # los vigilantes NO se detienen aquí: cada ciclo nota la nueva generación, arranca el suyo y solo entonces suelta el viejo (sin hueco)

    def _consume(self) -> None:
        while not self.stop.is_set():
            self._marcar("consume")
            try:
                batch = {self.q.get(timeout=2)}
            except queue.Empty:
                continue
            t0 = time.time()
            while time.time() - t0 < 2.0 and len(batch) < 500:  # junta la ráfaga antes de revisar
                try:
                    batch.add(self.q.get(timeout=0.5))
                except queue.Empty:
                    pass
            self._marcar("consume")
            try:
                self.fim.scan(paths=sorted(batch))
            except Exception as e:
                self.alerter.emit("low", "monitor", "error", f"Error al revisar cambios: {type(e).__name__}", key="mon:err:fim")

    # ---------- hilos
    def _guard(self, name: str, fn) -> None:
        """Mantiene en marcha un vigilante. Si se detiene o falla se avisa: callado, parecería que sigue vigilando.

        `fn` devuelve False si no puede funcionar en este equipo (ya lo avisó) y «cambio» si pide arrancar de nuevo a propósito."""
        caidas: list[float] = []
        while not self.stop.is_set():
            try:
                resultado, motivo = fn(), "se detuvo"
            except Exception as e:
                resultado, motivo = None, f"falló ({type(e).__name__})"
            if self.stop.is_set():
                return
            if resultado not in (False, "cambio"):
                # systemd manda la señal de detenerse a todo el grupo a la vez: el programa auxiliar puede cerrarse antes de que la reciba
                # el monitor. Si la orden llega en este rato, no fue una caída sino el apagado o la actualización.
                if self.stop.wait(GRACIA_PARADA):
                    return
                ahora = time.time()
                caidas = [x for x in caidas if ahora - x < 600] + [ahora]
                grave = len(caidas) >= 3
                self.alerter.emit("high" if grave else "medium", "monitor", "error", f"El módulo {name} {motivo}; se reinicia" + (" (lleva varias caídas seguidas: puede que no esté vigilando)" if grave else ""),
                                  key=f"mon:err:{name}:{grave}")
            if self.stop.wait(60 if resultado is False or len(caidas) >= 3 else 5):
                return

    def _on_term(self, *a) -> None:
        """Con PIN configurado, una orden de detener sin autorización no apaga Sentinel: avisa de inmediato y sigue vigilando.
        (El apagado o reinicio del equipo y las paradas autorizadas con el PIN sí lo detienen.)"""
        try:
            if plataforma.ES_MAC:
                # launchd no deja distinguir un apagado de una orden de detener, y tampoco deja negarse: se avisa y se sale
                if pin.required() and not pin.stop_authorized():
                    self.alerter.emit("high", "pin", "detenido_sin_pin", "Sentinel recibió la orden de detenerse sin el PIN: apagado o reinicio del equipo, o alguien lo detuvo. Si no fuiste tú, revísalo.", key=f"pin:term:{int(core.now())}")
            elif pin.required() and not pin.stop_authorized() and not pin.shutting_down():
                if not pin.package_update_running():
                    self.alerter.emit("critical", "pin", "intento_detener", "Alguien intentó detener Sentinel sin el PIN (systemctl stop, kill u otra vía). Sigue vigilando; si fuiste tú, usa «sudo sentinel detener».", key=f"pin:term:{int(core.now())}")
                    return
                self.alerter.emit("info", "monitor", "reinicio_por_paquetes", "Sentinel se reinicia porque hay una actualización de paquetes en curso (apt)", key=f"mon:pkg:{int(core.now() // 60)}")
        except Exception:
            pass
        self.stop.set()

    # ---------- bucle principal
    def _paso(self, nombre: str, fn, gravedad: str = "low", factor: int = 1) -> bool:
        """Ejecuta un paso del bucle principal aislado: si falla se registra y el monitor sigue con los demás pasos.

        Un paso que falla varias vueltas seguidas emite un evento (con clave fija para no inundar): si no, un disco lleno
        o un error permanente pasaría callado, o tumbaría el monitor y systemd lo reiniciaría en bucle sin avisar a nadie."""
        fallos = self.__dict__.setdefault("_fallos", {})
        self._marcar("bucle", factor)
        try:
            fn()
        except Exception as e:
            fallos[nombre] = fallos.get(nombre, 0) + 1
            print(f"sentinel monitor: el paso «{nombre}» falló ({type(e).__name__}: {e})", file=sys.stderr, flush=True)
            if fallos[nombre] == 3 or (fallos[nombre] > 3 and fallos[nombre] % 60 == 0):
                try:
                    self.alerter.emit(gravedad, "monitor", "error", f"El paso «{nombre}» del monitor lleva {fallos[nombre]} vueltas fallando ({type(e).__name__}); el resto sigue funcionando", key=f"mon:paso:{nombre}")
                except Exception:
                    pass          # si ni siquiera se puede avisar (disco lleno), queda el registro en el journal
            return False
        finally:
            self._marcar("bucle")
        fallos.pop(nombre, None)
        return True

    def _vuelta(self) -> None:
        """Una vuelta del bucle principal: cada paso va en su propio try/except (ver «_paso»)."""
        t = core.now()
        ult = self._ult
        every = self.cfg.getint("hostcheck", "interval_seconds", fallback=300)
        self._paso("latido", self.heartbeat)
        self._paso("bloqueos", self.banner.expire)
        if t - getattr(self, "_upd", 0) > update.TTL:
            self._upd = t
            self._paso("actualizaciones", self._buscar_actualizacion)
        if t - getattr(self, "_pruned", 0) > 86400:
            self._pruned = t
            self._paso("limpieza", lambda: self.intel.store.prune(self.cfg.getint("intel", "retention_days", fallback=90)))
        self._paso("latido externo", lambda: self._latido_externo(t))
        if t - ult.get("raices", 0) >= 30:
            ult["raices"] = t
            self._paso("raíces vigiladas", self._revisar_raices)
        if t - ult["fw"] >= self.cfg.getint("firewall", "refresh_seconds", fallback=60):
            ult["fw"] = t

            def fw():
                self.banner.reafirmar()                      # macOS olvida los bloqueos al reiniciar
                firewall.watch(self.cfg, self.alerter)       # foto para el panel (nunca con información vieja) y aviso si alguien cambia las reglas por fuera
            self._paso("firewall", fw)
        if t - getattr(self, "_endurecer", 0) >= endurecer.ANOTAR_CADA:
            self._endurecer = t
            self._paso("endurecimiento", endurecer.anotar_estado)   # lo que solo puede leer un administrador, para la página «Endurecimiento»
        if t - ult["host"] >= every:
            ult["host"] = t
            self._paso("revisión del equipo", lambda: self.host.run(deep=False))
        if t - ult["fim"] >= 900:
            ult["fim"] = t
            self._paso("revisión de integridad", self._revision_completa)
        if t - ult["deep"] >= PROFUNDA_CADA:
            ult["deep"] = t
            if self._paso("revisión profunda", lambda: (self._revision_completa(deep=True), self.host.run(deep=True)), "medium", factor=3):   # la revisión profunda puede tardar mucho más
                self._guardar_profunda(core.now())        # la fecha se guarda solo cuando la revisión terminó
            else:
                ult["deep"] = t - PROFUNDA_CADA + PROFUNDA_REINTENTO      # falló: se reintenta en una hora, no en un día

    def _revision_completa(self, deep: bool = False) -> None:
        """Revisión completa de archivos; al terminar lo anota para que el temporizador de respaldo («sentinel scan --watchdog») no la repita."""
        self.fim.scan(deep=deep) if deep else self.fim.scan()
        fim.marcar_revision_completa()

    @staticmethod
    def _ruta_profunda() -> str:
        return os.path.join(core.state_dir(), "ultima_revision_profunda.json")

    def _guardar_profunda(self, t: float) -> None:
        try:
            core.atomic_write_json(self._ruta_profunda(), {"fin": t})
        except OSError:
            pass          # sin disco no se puede recordar: la próxima vez correrá antes de tiempo, que es lo seguro

    def _primera_profunda(self, t: float) -> float:
        """Valor inicial de `ult["deep"]` al arrancar. El monitor se reinicia al apagar, al actualizar y al cambiar un ajuste, así que
        la fecha de la última revisión profunda se lee del disco. Si pasó más de un día (o nunca corrió, o la fecha es ilegible o del
        futuro) se lanza `PROFUNDA_MARGEN` segundos después del arranque, para no sumar esa carga al inicio del equipo."""
        ultima = (core.read_json(self._ruta_profunda(), {}) or {}).get("fin")
        if not isinstance(ultima, (int, float)) or isinstance(ultima, bool) or ultima > t or t - ultima >= PROFUNDA_CADA:
            return t + PROFUNDA_MARGEN - PROFUNDA_CADA
        return float(ultima)

    def _buscar_actualizacion(self) -> None:
        u = update.check(self.cfg, force=True)
        if u["available"]:
            self.alerter.emit("low", "update", "disponible", f"Hay una versión nueva de Sentinel: {u['latest']} (tienes la {u['current']}). Ábrela en el panel para actualizar.", key=f"update:{u['latest']}")

    def _latido_externo(self, t: float) -> None:
        hb = self.cfg.get("alerts", "heartbeat_url", fallback="")
        if hb and t - getattr(self, "_hb", 0) >= self.cfg.getint("alerts", "heartbeat_seconds", fallback=300):
            self._hb = t
            threading.Thread(target=heartbeat.ping, args=(hb,), daemon=True).start()      # no frena el monitor si el servicio tarda

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self._on_term)
        signal.signal(signal.SIGINT, lambda *a: self.stop.set())
        core.ensure_dir(core.state_dir(), 0o750)
        if self.fim.load() is None:
            self.alerter.emit("info", "monitor", "primera_vez", f"Creando referencias de integridad ({self.fim.init()} elementos)", key="mon:init")
        live = self.live_fim()
        jobs = [("autenticacion", lambda: self.auth.follow(self.stop.is_set)), ("senuelos", lambda: honeypot.follow_log(self.on_decoy, stop=self.stop.is_set))]
        if self.web.paths() and self.cfg.getboolean("weblog", "enabled", fallback=True):
            jobs.append(("web", lambda: self.web.follow(self.stop.is_set)))
        if self.cfg.getboolean("packets", "enabled", fallback=True) and core.is_root():
            jobs.append(("paquetes", lambda: self.pkts.run(self.stop.is_set)))
        for name, fn in jobs:
            t = threading.Thread(target=self._guard, args=(name, fn), daemon=True)
            t.start(); self.threads.append(t)
        self.alerter.emit("info", "monitor", "inicio", f"Sentinel {core.VERSION} iniciado (vigilancia en vivo de archivos: {('sí' + (', ' + self.vigilancia if self.vigilancia else '')) if live else 'no, revisión periódica'})", key=f"mon:start:{int(core.now())}")
        self._marcar("bucle")
        threading.Thread(target=self._vigilante_tiempo, daemon=True).start()
        self._ult = {"host": 0.0, "fim": 0.0, "fw": 0.0, "deep": self._primera_profunda(core.now())}
        every = self.cfg.getint("hostcheck", "interval_seconds", fallback=300)
        while not self.stop.is_set():
            self._vuelta()
            self.stop.wait(min(10, every))
        self._soltar_relevos()
        for p in list(self.procs):
            p.terminate()
        self.alerter.emit("info", "monitor", "detenido", "Sentinel se detuvo", key=f"mon:stop:{int(core.now())}")
