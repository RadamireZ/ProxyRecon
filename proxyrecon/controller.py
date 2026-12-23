"""Gestione del motore mitmdump e degli scope (host, docker, explicit).

Ogni scope ha uno stato: running (cache attiva), stopped (inoltra tutto senza
rispondere dalla cache, continua a salvare), off (non intercettato). Il motore
gira finché almeno uno scope non è off; poweroff spegne tutto.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import pwd
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import proxyrecon
from proxyrecon import netredirect
from proxyrecon.config import SCOPES, STATES, Config
from proxyrecon.rules import TargetScope
from proxyrecon.store import Store

log = logging.getLogger("proxyrecon.controller")

READY_TIMEOUT = 20.0
LOG_MAX_BYTES = 10 * 1024 * 1024
TRANSPARENT = ("host", "docker")


class ControllerError(RuntimeError):
    pass


def _listeners() -> dict[int, set[str]]:
    """Porte TCP in LISTEN -> inode dei loro socket, lette da /proc (nessuna connessione di prova)."""
    found: dict[int, set[str]] = {}
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(name) as fh:
                next(fh)
                for line in fh:
                    parts = line.split()
                    if parts[3] == "0A":
                        found.setdefault(int(parts[1].rsplit(":", 1)[1], 16), set()).add(parts[9])
        except OSError:
            pass
    return found


def _socket_inodes(pid: int) -> set[str]:
    """Inode dei socket aperti da un processo."""
    inodes: set[str] = set()
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return inodes
    for fd in fds:
        try:
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if link.startswith("socket:["):
            inodes.add(link[8:-1])
    return inodes


def _loopback_nameservers() -> list[str]:
    found = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                try:
                    if ipaddress.ip_address(parts[1].split("%")[0]).is_loopback:
                        found.append(parts[1])
                except ValueError:
                    pass
    except OSError:
        pass
    return found


class ProxyController:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.proc: subprocess.Popen | None = None
        self.started_at: float | None = None
        self.last_error: str | None = None
        self.warnings: list[str] = []
        self.states: dict[str, str] = {s: "off" for s in SCOPES}
        self.rules: set[str] = set()
        self._lock = threading.RLock()
        self._stopping = False
        threading.Thread(target=self._watchdog, name="proxyrecon-watchdog", daemon=True).start()

    # ---- preparazione ----

    def _proxy_user(self) -> pwd.struct_passwd | None:
        name = self.cfg.proxy.run_as_user
        if not name:
            return None
        try:
            return pwd.getpwnam(name)
        except KeyError:
            raise ControllerError(f"Utente '{name}' inesistente: esegui scripts/install.sh") from None

    def prepare(self) -> None:
        """Crea directory e database con i permessi giusti. Sicuro da rieseguire."""
        user = self._proxy_user()
        uid, gid = (user.pw_uid, user.pw_gid) if user else (None, None)
        self.cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg.confdir.mkdir(parents=True, exist_ok=True)
        if uid is not None and os.geteuid() == 0:
            for d in (self.cfg.data_dir, self.cfg.confdir):
                os.chown(d, uid, gid)
                os.chmod(d, 0o750)
        Store.initialize(self.cfg.db_path, uid, gid)

    def boot(self) -> None:
        """All'avvio del servizio: pulisce regole orfane e applica gli stati di default del config."""
        self.prepare()
        if os.geteuid() == 0 and netredirect.active_parts():
            log.warning("Trovate regole PROXYRECON_* rimaste da un'esecuzione precedente: le rimuovo")
            netredirect.remove()
        self._write_states()
        for scope in SCOPES:
            state = getattr(self.cfg.scopes, scope)
            if state == "off":
                continue
            try:
                self.set_scope(scope, state)
            except ControllerError as exc:
                self.warnings.append(f"{scope}: non avviato al boot: {exc}")
                log.warning("Scope %s non avviato al boot: %s", scope, exc)

    def _write_states(self) -> None:
        store = Store(self.cfg.db_path)
        try:
            store.set_states(self.states)
        finally:
            store.close()

    def _check_enable(self, scope: str, user) -> None:
        is_root = os.geteuid() == 0
        if user and not is_root and user.pw_uid != os.geteuid():
            raise ControllerError(f"Serve root per avviare il proxy come utente '{user.pw_name}'")
        if scope == "explicit":
            if not self.cfg.proxy.explicit_port:
                raise ControllerError("Proxy esplicito disattivato nel config (explicit_port = 0)")
            return
        if not is_root:
            raise ControllerError("Gli scope trasparenti (Sistema, Docker) richiedono root")
        if user is None or user.pw_uid == 0:
            raise ControllerError("Gli scope trasparenti richiedono run_as_user non-root (esclusione dal redirect)")
        if scope == "host" and self.cfg.dns.enabled and not self.cfg.dns.upstream and (lo := _loopback_nameservers()):
            raise ControllerError(
                f"/etc/resolv.conf usa un resolver locale ({', '.join(lo)}): il DNS andrebbe in loop. "
                "Imposta [dns] upstream (es. [\"1.1.1.1\"]) oppure [dns] enabled = false")

    # ---- motore ----

    def _command(self, states: dict[str, str]) -> list[str]:
        p = self.cfg.proxy
        exe = Path(sys.executable).with_name("mitmdump")
        cmd = [str(exe)] if exe.exists() else [sys.executable, "-c", "from mitmproxy.tools.main import mitmdump; mitmdump()"]
        for mode in self.cfg.modes_for(states):
            cmd += ["--mode", mode]
        options: dict = {
            "confdir": str(self.cfg.confdir),
            # lazy: per una risposta dalla cache il target non viene nemmeno contattato
            "connection_strategy": "lazy",
            "stream_large_bodies": p.stream_large_bodies,
            "flow_detail": "0",
            "termlog_verbosity": "warn",
        }
        if self.cfg.dns.upstream:
            options["dns_name_servers"] = list(self.cfg.dns.upstream)
        options.update(p.mitmproxy_options)
        cmd += ["-s", str(Path(proxyrecon.__file__).with_name("addon.py"))]
        options["proxyrecon_db"] = str(self.cfg.db_path)
        if self.cfg.source:
            options["proxyrecon_config"] = str(self.cfg.source)
        for key, value in options.items():
            for v in value if isinstance(value, list) else [value]:
                if isinstance(v, bool):
                    v = "true" if v else "false"
                cmd += ["--set", f"{key}={v}"]
        return cmd

    def _open_log(self):
        path = self.cfg.log_path
        if path.exists() and path.stat().st_size > LOG_MAX_BYTES:
            path.replace(path.with_suffix(".log.1"))
        fh = open(path, "a", buffering=1)
        fh.write(f"\n=== avvio {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")
        return fh

    def _log_tail(self, lines: int = 15) -> str:
        try:
            return "\n".join(self.cfg.log_path.read_text(errors="replace").splitlines()[-lines:])
        except OSError:
            return ""

    def _port_owners(self, ports) -> tuple[set[int], set[int]]:
        """(porte su cui ascolta il motore, porte occupate da altri processi)."""
        listeners = _listeners()
        mine = _socket_inodes(self.proc.pid) if self.running else set()
        ours = {p for p in ports if listeners.get(p, set()) & mine}
        return ours, {p for p in ports if p in listeners and p not in ours}

    def _check_ports_free(self, ports) -> None:
        busy = self._port_owners(ports)[1]
        if busy:
            raise ControllerError(f"Porta già in uso da un altro processo: {', '.join(map(str, sorted(busy)))}")

    def _start_engine(self, states: dict[str, str], user) -> None:
        self._check_ports_free({port for s in SCOPES if states[s] != "off" for port in self.cfg.scope_ports(s)})
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.cfg.data_dir),
            "LANG": "C.UTF-8",
            "PYTHONUNBUFFERED": "1",  # log subito su proxy.log, anche se il processo muore
            "PYTHONPATH": str(Path(proxyrecon.__file__).parent.parent),
        }
        kwargs: dict = {}
        if user and os.geteuid() == 0 and user.pw_uid != 0:
            kwargs = {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": []}
        logfh = self._open_log()
        try:
            self.proc = subprocess.Popen(
                self._command(states), stdin=subprocess.DEVNULL, stdout=logfh, stderr=subprocess.STDOUT,
                env=env, cwd=str(self.cfg.data_dir), start_new_session=True, **kwargs,
            )
        finally:
            logfh.close()
        self.started_at = time.time()
        log.info("Motore avviato (pid %s)", self.proc.pid)

    def _wait_ports(self, ports: list[int]) -> None:
        deadline = time.time() + READY_TIMEOUT
        while time.time() < deadline:
            if self.proc is None or self.proc.poll() is not None:
                code = self.proc.returncode if self.proc else "?"
                raise ControllerError(f"mitmdump terminato (codice {code}):\n{self._log_tail()}")
            # Deve ascoltare il motore: un altro processo sulla stessa porta non conta.
            if self._port_owners(ports)[0] >= set(ports):
                return
            time.sleep(0.2)
        raise ControllerError(f"mitmdump non in ascolto su {ports} dopo {READY_TIMEOUT:.0f}s:\n{self._log_tail()}")

    def _stop_engine(self) -> None:
        self._stopping = True
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.send_signal(signal.SIGTERM)
                try:
                    self.proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
            if self.proc:
                log.info("Motore fermato")
            self.proc = None
            self.started_at = None
        finally:
            self._stopping = False

    def _remove_rules(self, part: str | None = None) -> None:
        if os.geteuid() != 0:
            return
        netredirect.remove(part)
        if part is None:
            self.rules.clear()
        else:
            self.rules.discard(part)

    # ---- scope ----

    def set_scope(self, scope: str, state: str) -> None:
        if scope not in SCOPES or state not in STATES:
            raise ControllerError(f"Scope/stato non valido: {scope}/{state}")
        with self._lock:
            prev = self.states[scope]
            if prev == state:
                return
            user = self._proxy_user()
            if state != "off":
                self._check_enable(scope, user)
            new = {**self.states, scope: state}

            if all(s == "off" for s in new.values()):
                self.poweroff()
                return
            if prev == "off" and self.running:
                # Motore già attivo: l'addon aprirà il listener da solo, la porta va controllata ora.
                self._check_ports_free(self.cfg.scope_ports(scope))

            if state == "off":
                # Prima si stacca il redirect, poi l'addon chiude il listener.
                if scope in TRANSPARENT:
                    self._remove_rules(scope)
                    if not any(new[s] != "off" for s in TRANSPARENT):
                        self._remove_rules("base")
                self.states = new
                self._write_states()
                log.info("Scope %s: off", scope)
                return

            self.states = new
            self._write_states()
            if prev != "off":  # running <-> stopped: lo applica l'addon
                log.info("Scope %s: %s", scope, state)
                return
            try:
                self.last_error = None
                if not self.running:
                    self._start_engine(new, user)
                self._wait_ports(self.cfg.scope_ports(scope))
                if scope in TRANSPARENT:
                    if "base" not in self.rules:
                        self.warnings += netredirect.apply("base", self.cfg, user.pw_uid)
                        self.rules.add("base")
                    self.warnings += netredirect.apply(scope, self.cfg, user.pw_uid)
                    self.rules.add(scope)
                log.info("Scope %s: %s", scope, state)
            except Exception as exc:
                self.last_error = str(exc)
                self.states = {**self.states, scope: "off"}
                if scope in TRANSPARENT:
                    self._remove_rules(scope)
                if all(s == "off" for s in self.states.values()):
                    self.poweroff()
                else:
                    self._write_states()
                raise ControllerError(str(exc)) from exc

    def poweroff(self) -> None:
        """Spegne tutto: prima il redirect (il traffico torna diretto), poi il motore."""
        with self._lock:
            self._remove_rules()
            self.states = {s: "off" for s in SCOPES}
            self._write_states()
            self._stop_engine()

    def _watchdog(self) -> None:
        """Se mitmdump muore da solo, toglie subito il redirect: niente traffico verso porte chiuse."""
        while True:
            time.sleep(1)
            with self._lock:
                if self.proc and not self._stopping and self.proc.poll() is not None:
                    self.last_error = (f"mitmdump terminato inaspettatamente (codice {self.proc.returncode}):\n"
                                       f"{self._log_tail()}")
                    log.error(self.last_error)
                    self.poweroff()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def status(self) -> dict:
        # Senza lock: deve rispondere anche mentre set_scope() attende il motore.
        proc = self.proc
        running = proc is not None and proc.poll() is None
        p = self.cfg.proxy
        ports = ", ".join(map(str, p.intercept_ports))
        dns = " + DNS" if self.cfg.dns.enabled else ""
        describe = {
            "host": f"TCP {ports}{dns}",
            "docker": f"{', '.join(p.docker_interfaces)} · TCP {ports}{dns}",
            "explicit": f"{p.explicit_listen}:{p.explicit_port}" if p.explicit_port else "disattivato",
        }
        return {
            "engine": {"running": running, "pid": proc.pid if running else None,
                       "started_at": self.started_at if running else None},
            "scopes": {s: {"state": self.states[s], "detail": describe[s],
                           "redirect": (s in self.rules) if s in TRANSPARENT else None} for s in SCOPES},
            "transparent_available": os.geteuid() == 0,
            "dns": self.cfg.dns.enabled,
            "learning": self.cfg.learning.enabled,
            "target": TargetScope(self.cfg.cache).summary(),
            "last_error": self.last_error,
            "warnings": self.warnings,
            "ca_cert": str(self.cfg.ca_cert_path),
        }
