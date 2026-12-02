#!/usr/bin/env python3
"""Small local container-entrypoint supervisor (test harness only).

The supervisor starts one *generation* of a main process.  The main process
may spawn children and, during a reload, hand the listening port to a
successor main.  Two stop strategies are implemented so their results can be
compared directly:

``generation``
    Stop exactly the processes belonging to a generation: its main plus every
    process the supervisor saw in that generation's event stream (workers,
    fd-holding carriers, detached orphans).  Newer generations are never
    touched, even if they share the process group of an older one.

``process_group``
    Signal the process group of the generation main (``killpg``).  This is the
    classic "kill the job" move.  It is quick, but any successor main that the
    old main spawned - and which therefore inherited the old main's process
    group - is killed as collateral.  Processes detached into their own session
    (orphans) escape it instead.

Shutdown order (both strategies)
    1. Every live generation main is asked to stop accepting and drain.  The
    supervisor waits (bounded) for the server-side TCP connections on the
    reload port to reach zero.
    2. If the drain deadline is exceeded, the processes owning the lingering
    connections are terminated and the work they owned is recorded.
    3. Child processes that do **not** hold the port (workers, demoted old
    mains) are reclaimed first; children that do hold the port (carriers,
    detached orphans) are reclaimed last.  SIGTERM first, SIGKILL after the
    per-phase grace.
    4. Any tracked process still alive is swept last, with the work it owned
    attributed in the report.

This module is deliberately not production init.  It runs test processes on
127.0.0.1 and reads ``/proc`` to learn who owns the reload port.
"""

import argparse
import ctypes
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid

LISTEN_STATE = "0A"
# TCP states meaning a server-side connection still exists.
ACTIVE_STATES = {"01", "02", "03", "04", "05", "08", "09", "0B"}


def become_subreaper():
    """Adopt orphaned grandchildren so they can be reaped, not zombified."""
    try:
        libc = ctypes.CDLL("libc.so.6")
        # prctl(PR_SET_CHILD_SUBREAPER, 1)
        return libc.prctl(36, 1, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


def default_signals():
    """Give subprocesses OS-default signal dispositions."""
    for name in ("SIGTERM", "SIGINT", "SIGQUIT", "SIGUSR1", "SIGHUP"):
        try:
            signal.signal(getattr(signal, name), signal.SIG_DFL)
        except (AttributeError, ValueError):
            pass


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def as_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# /proc introspection
# ---------------------------------------------------------------------------


def read_tcp_tables():
    rows = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path, "r") as handle:
                lines = handle.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10 or parts[9] == "0":
                continue
            try:
                local_port = int(parts[1].rsplit(":", 1)[1], 16)
                remote_port = int(parts[2].rsplit(":", 1)[1], 16)
            except (ValueError, IndexError):
                continue
            rows.append({"local_port": local_port, "remote_port": remote_port,
                         "state": parts[3], "inode": parts[9]})
    return rows


def inode_to_pids(inodes):
    wanted = {"socket:[%s]" % inode for inode in inodes}
    owners = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return owners
    for name in names:
        if not name.isdigit():
            continue
        fd_dir = "/proc/%s/fd" % name
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink("%s/%s" % (fd_dir, fd))
            except OSError:
                continue
            if link in wanted:
                owners.setdefault(link[8:-1], set()).add(int(name))
    return owners


def pid_stat(pid):
    try:
        with open("/proc/%d/stat" % pid, "r") as handle:
            data = handle.read()
    except OSError:
        return None
    pieces = data.rsplit(")", 1)
    if len(pieces) != 2:
        return None
    fields = pieces[1].split()
    try:
        return {"state": fields[0], "ppid": int(fields[1]), "pgrp": int(fields[2]),
                "session": int(fields[3]), "starttime": int(fields[19])}
    except (IndexError, ValueError):
        return None


def proc_alive(pid):
    stat = pid_stat(pid)
    return bool(stat and stat["state"] != "Z")


class PortProbe:
    """Sample which PIDs own the reload port and its live connections."""

    def __init__(self, port, interval=0.02):
        self.port = port
        self.interval = interval
        self._stop = threading.Event()
        self._thread = None
        self.lock = threading.Lock()
        self.listeners = {}
        self.connections = {}
        self.history = []
        self.peak_connections = 0

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=0.5)

    def snapshot(self):
        rows = read_tcp_tables()
        listen = {row["inode"] for row in rows
                  if row["local_port"] == self.port
                  and row["state"] == LISTEN_STATE}
        conns = {row["inode"] for row in rows
                 if row["local_port"] == self.port
                 and row["state"] in ACTIVE_STATES}
        owners = inode_to_pids(listen | conns)
        return {"listen": {inode: owners.get(inode, set()) for inode in listen},
                "conns": {inode: owners.get(inode, set()) for inode in conns}}

    def _loop(self):
        key = None
        while not self._stop.is_set():
            try:
                snap = self.snapshot()
            except Exception:  # noqa: BLE001 - sampling must never die
                traceback.print_exc()
                time.sleep(self.interval)
                continue
            listener_pids = set().union(*snap["listen"].values()) if snap["listen"] else set()
            new_key = (bool(snap["listen"]), tuple(sorted(listener_pids)),
                       len(snap["conns"]))
            with self.lock:
                self.listeners = snap["listen"]
                self.connections = snap["conns"]
                self.peak_connections = max(self.peak_connections,
                                            len(snap["conns"]))
                if new_key != key:
                    self.history.append({"t": time.monotonic(),
                                         "listening": bool(snap["listen"]),
                                         "owners": sorted(listener_pids),
                                         "connections": len(snap["conns"])})
                    key = new_key
            time.sleep(self.interval)

    def current(self):
        with self.lock:
            listener_pids = set().union(*self.listeners.values()) if self.listeners else set()
            conn_pids = set().union(*self.connections.values()) if self.connections else set()
            return {"listening": bool(self.listeners),
                    "listener_pids": set(listener_pids),
                    "connection_pids": set(conn_pids),
                    "connection_count": len(self.connections),
                    "peak_connections": self.peak_connections}


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------


class Supervisor:
    """Start, reload, compare-reclaim and shut down one container's process tree.

    Supported reload depth is one (the watched main spawns its successor).  A
    successor receives its serving token from its parent; this harness does
    not mint tokens for a second reload.
    """

    def __init__(self, *, strategy="generation", port=None, target=None,
                 workdir=None, drain_ms=1500, term_ms=400, kill_ms=400,
                 first_bind_delay_ms=0, child_bind_delay_ms=0,
                 crash_after_reload_ms=None, carry_after_demote=False,
                 pass_legacy_to_child=False, child_accept_legacy=False,
                 archive_legacy_in_state=False, target_drain_ms=3000,
                 legacy_token=None, log_lines=False):
        if strategy not in ("generation", "process_group"):
            raise ValueError("strategy must be generation or process_group")
        self.strategy = strategy
        self.port = port or free_port()
        here = os.path.dirname(os.path.abspath(__file__))
        self.target = target or os.path.join(here, "tests", "sigtarget.py")
        self.workdir = workdir or tempfile.mkdtemp(prefix="entrypoint-supervisor-")
        self.drain_ms = drain_ms
        self.term_ms = term_ms
        self.kill_ms = kill_ms
        self.first_bind_delay_ms = first_bind_delay_ms
        self.child_bind_delay_ms = child_bind_delay_ms
        self.crash_after_reload_ms = crash_after_reload_ms
        self.carry_after_demote = carry_after_demote
        self.pass_legacy_to_child = pass_legacy_to_child
        self.child_accept_legacy = child_accept_legacy
        self.archive_legacy_in_state = archive_legacy_in_state
        self.target_drain_ms = target_drain_ms
        self.log_lines = log_lines

        self.ctl_base = os.path.join(self.workdir, "control")
        self.state_path = os.path.join(self.workdir, "state.json")
        self.legacy_path = os.path.join(self.workdir, "legacy-credential")
        self.legacy_token = legacy_token or "legacy-%s" % uuid.uuid4().hex[:12]

        self.lock = threading.RLock()
        self._cv = threading.Condition(self.lock)
        self.events = []
        self.gens = {}
        self.gens_order = []
        self.pids = {}
        self.tasks = {}
        self.probe = PortProbe(self.port)
        self._reader_stop = threading.Event()
        self._reader = None
        self.proc = None
        self._statuses = {}
        self.report_data = {"phases": [], "reclaims": [], "shutdowns": [],
                            "probes": [], "reloads": []}
        self._legacy_fd = None
        self._next_token = ""
        self._ctl_lock = threading.Lock()
        self._started = False

    # -- lifecycle ---------------------------------------------------------

    def _gen_ctl(self, tag):
        return "%s.%s" % (self.ctl_base, tag)

    def _write_ctl(self, tag, line):
        with self._ctl_lock:
            try:
                with open(self._gen_ctl(tag), "a") as handle:
                    handle.write(line + "\n")
                    handle.flush()
            except OSError:
                pass

    def start(self):
        if self._started:
            return self
        become_subreaper()
        os.makedirs(self.workdir, exist_ok=True)
        with open(self.legacy_path, "w") as handle:
            handle.write(self.legacy_token + "\n")
        self._legacy_fd = os.open(self.legacy_path, os.O_RDONLY)

        token1 = "main-%s" % uuid.uuid4().hex[:12]
        self._next_token = "main-%s" % uuid.uuid4().hex[:12]
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": "",
            "SUP_TAG": "g1",
            "SUP_PORT": str(self.port),
            "SUP_CTL_BASE": self.ctl_base,
            "SUP_STATE": self.state_path,
            "SUP_MAIN_TOKEN": token1,
            "SUP_NEXT_TOKEN": self._next_token,
            "SUP_LEGACY_FD": str(self._legacy_fd),
            "SUP_ARCHIVE_LEGACY": "1" if self.archive_legacy_in_state else "0",
            "SUP_PASS_LEGACY_TO_CHILD": "1" if self.pass_legacy_to_child else "0",
            "SUP_CHILD_ACCEPT_LEGACY": "1" if self.child_accept_legacy else "0",
            "SUP_CHILD_TAG": "g2",
            "SUP_CHILD_BIND_DELAY_MS": str(self.child_bind_delay_ms),
            "SUP_BIND_DELAY_MS": str(self.first_bind_delay_ms),
            "SUP_CARRY_AFTER_DEMOTE": "1" if self.carry_after_demote else "0",
            "SUP_CRASH_AFTER_SPAWN_MS": str(self.crash_after_reload_ms or 0),
            "SUP_DRAIN_MS": str(self.target_drain_ms),
            "SUP_SUPERVISOR": str(os.getpid()),
        }
        self.probe.start()
        self.proc = subprocess.Popen(
            [sys.executable, "-I", self.target], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            close_fds=True, pass_fds=(self._legacy_fd,),
            start_new_session=True, preexec_fn=default_signals)
        with self.lock:
            self.gens["g1"] = {
                "tag": "g1", "main_pid": self.proc.pid, "token": token1,
                "pgid": None, "parent": None, "state": "starting",
                "started": time.monotonic(),
            }
            self.gens_order.append("g1")
            self.pids[self.proc.pid] = {"gen": "g1", "role": "main",
                                        "starttime": None,
                                        "seen": time.monotonic()}
        self._reader = threading.Thread(target=self._read_stdout, daemon=True)
        self._reader.start()
        self._started = True
        self.wait_until(lambda: self.gens["g1"].get("pgid") is not None, 1.5)
        self.wait_for_listener(2.5)
        return self

    # -- event stream ------------------------------------------------------

    def _read_stdout(self):
        stream = self.proc.stdout
        while not self._reader_stop.is_set():
            line = stream.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip("\n")
            if self.log_lines:
                sys.stderr.write("target %s\n" % text)
            fields = {}
            for token in text.split(","):
                if "=" in token:
                    key, _, value = token.partition("=")
                    fields[key.strip().upper()] = value
            if not fields:
                continue
            with self._cv:
                fields["_ts"] = time.monotonic()
                fields["_raw"] = text
                self.events.append(fields)
                self._ingest(fields)
                self._cv.notify_all()
        with self._cv:
            self._cv.notify_all()

    def _ingest(self, fields):
        pid = as_int(fields.get("PID"))
        tag = fields.get("TAG")
        action = fields.get("ACTION", "")
        now = fields["_ts"]
        if pid is not None and tag:
            info = self.pids.setdefault(pid, {"gen": tag, "role": "unknown",
                                              "starttime": None, "seen": now})
            info["gen"] = tag
            stat = pid_stat(pid)
            if stat:
                info.update({"starttime": stat["starttime"], "pgid": stat["pgrp"],
                             "session": stat["session"]})
            role = {"start": "main", "worker_start": "worker",
                    "carrier_start": "carrier", "orphan_start": "orphan"}.get(action)
            if role:
                info["role"] = role

        if action == "start":
            gen = self.gens.setdefault(tag, {"tag": tag, "parent": None,
                                             "token": None, "pgid": None})
            gen.update({"main_pid": pid, "started": now, "state": "running"})
            gen["pgid"] = as_int(fields.get("PGID"))
        elif action == "child_spawned":
            child_tag = fields.get("NEW_TAG")
            child_pid = as_int(fields.get("CHILD_PID"))
            if child_tag:
                gen = self.gens.setdefault(child_tag, {})
                gen.update({"tag": child_tag, "parent": tag, "state": "starting",
                            "started": now, "main_pid": child_pid,
                            "token": self._next_token})
                if child_tag not in self.gens_order:
                    self.gens_order.append(child_tag)
            if child_pid is not None:
                self.pids.setdefault(child_pid, {"gen": child_tag, "role": "main",
                                                 "starttime": None, "seen": now})
        elif action == "child_spawn_failed":
            child_tag = fields.get("NEW_TAG")
            if child_tag in self.gens:
                self.gens[child_tag]["state"] = "spawn_failed"
        elif action == "listen":
            if as_int(fields.get("PORT")) == self.port and tag in self.gens:
                self.gens[tag]["state"] = "listening"
                self.gens[tag]["listening_at"] = now
        elif action == "listen_failed":
            if tag in self.gens:
                self.gens[tag]["state"] = "bind_failed"
        elif action == "listen_closed":
            if tag in self.gens:
                self.gens[tag]["listener_closed_at"] = now
                self.gens[tag]["listener_closed_reason"] = fields.get("REASON")
        elif action == "demoted":
            if tag in self.gens:
                self.gens[tag]["state"] = "demoted"
                self.gens[tag]["demoted_at"] = now
        elif action == "state_archived":
            if tag in self.gens:
                self.gens[tag]["archive_path"] = fields.get("PATH")
                self.gens[tag]["archive_leaked_legacy"] = bool(
                    as_int(fields.get("LEAKED_LEGACY")))
        elif action in ("exit", "crash"):
            if tag in self.gens:
                self.gens[tag]["state"] = "exited" if action == "exit" else "crashed"
                self.gens[tag]["exit_code"] = as_int(fields.get("CODE"))
                self.gens[tag]["ended_at"] = now
        elif action == "task_begin":
            task = fields.get("TASK")
            if task:
                self.tasks[task] = {
                    "task": task, "gen": tag,
                    "pid": as_int(fields.get("WHERE")) or pid,
                    "begin": now, "end": None, "outcome": None,
                    "silent": task.startswith("quiet:"),
                }
        elif action == "task_end":
            # Quiet work completes without a result line; record the end so
            # it is not mistaken for work lost at shutdown.
            task = fields.get("TASK")
            if task and task in self.tasks:
                self.tasks[task]["end"] = now
                self.tasks[task]["outcome"] = "completed-unreported"
        elif action == "result":
            task = fields.get("TASK")
            if task:
                entry = self.tasks.setdefault(task, {"task": task, "gen": tag,
                                                     "begin": now,
                                                     "silent": False})
                entry.update({"pid": as_int(fields.get("PID")) or entry.get("pid"),
                              "end": now, "outcome": fields.get("OUTCOME"),
                              "reported_by": tag})

    # -- waits -------------------------------------------------------------

    def wait_until(self, predicate, timeout, interval=0.02):
        end = time.monotonic() + timeout
        with self._cv:
            while True:
                try:
                    if predicate():
                        return True
                except Exception:  # noqa: BLE001 - predicates are best effort
                    pass
                remaining = end - time.monotonic()
                if remaining <= 0:
                    try:
                        return bool(predicate())
                    except Exception:  # noqa: BLE001
                        return False
                self._cv.wait(min(interval, remaining))

    def wait_for_gen(self, tag, timeout=2.0):
        return self.wait_until(
            lambda: tag in self.gens and self.gens[tag].get("main_pid") is not None,
            timeout)

    def wait_for_listener(self, timeout=3.0, owner=None):
        def ok():
            snap = self.port_snapshot()
            return snap["listening"] and (owner is None
                                          or owner in snap["listener_pids"])
        return self.wait_until(ok, timeout)

    def wait_for_port_unbound(self, timeout=3.0):
        return self.wait_until(lambda: not self.port_snapshot()["listening"], timeout)

    def wait_for_connections(self, count, timeout=3.0):
        return self.wait_until(
            lambda: self.port_snapshot()["connection_count"] <= count, timeout)

    def wait_for_generation_exit(self, tag, timeout=2.0):
        gen = self.gens.get(tag)
        if not gen or gen.get("main_pid") is None:
            return True
        return self.wait_until(lambda: not self.pid_alive(gen["main_pid"]), timeout)

    def port_snapshot(self):
        return self.probe.current()

    # -- classification ----------------------------------------------------

    def pid_alive(self, pid):
        if not pid:
            return False
        stat = pid_stat(pid)
        if not stat or stat["state"] == "Z":
            return False
        with self.lock:
            info = self.pids.get(pid)
        if info and info.get("starttime") is not None:
            # Guard against PID reuse between observation and signalling.
            return stat["starttime"] == info["starttime"]
        return True

    def gen_pids(self, tag, alive_only=True):
        with self.lock:
            pids = [pid for pid, info in self.pids.items()
                    if info.get("gen") == tag]
        if alive_only:
            pids = [pid for pid in pids if self.pid_alive(pid)]
        return sorted(pids)

    def gen_of(self, pid):
        with self.lock:
            info = self.pids.get(pid)
        return info.get("gen") if info else None

    def role_of(self, pid):
        with self.lock:
            info = self.pids.get(pid)
        return info.get("role", "unknown") if info else "unknown"

    def tracked_alive_pids(self):
        with self.lock:
            pids = list(self.pids)
        return {pid for pid in pids if self.pid_alive(pid)}

    def latest_live_gen(self):
        with self.lock:
            for tag in reversed(self.gens_order):
                gen = self.gens.get(tag)
                if gen and gen.get("main_pid") and self.pid_alive(gen["main_pid"]):
                    return gen
        return None

    def token_for(self, tag=None):
        if tag is None:
            gen = self.latest_live_gen()
            return gen.get("token") if gen else ""
        return self.gens.get(tag, {}).get("token", "")

    def is_alive(self, pid):
        return self.pid_alive(pid)

    # -- client helpers ----------------------------------------------------

    def ping(self, token, timeout=1.0):
        try:
            conn = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
            conn.settimeout(timeout)
            conn.sendall(("OP=ping TOKEN=%s\n" % token).encode())
            data = conn.recv(256)
            conn.close()
        except OSError:
            return "unreachable"
        if b"PONG" in data:
            return "accepted"
        if b"DENIED" in data:
            return "denied"
        return "unknown"

    def task(self, task_id, token=None, timeout=1.0):
        token = self.token_for() if token is None else token
        try:
            conn = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
            conn.settimeout(max(timeout, 5.0))
            conn.sendall(("OP=task TASK=%s TOKEN=%s\n" % (task_id, token)).encode())
            data = conn.recv(512)
            conn.close()
        except OSError:
            return "unreachable"
        if b"OK" in data:
            return "ok"
        if b"DENIED" in data:
            return "denied"
        return "unknown"

    def request_through_gap(self, task_id, deadline_ms=5000, interval=0.03,
                            token=None):
        """Keep requesting through a reload gap; report refusals and recovery."""
        end = time.monotonic() + deadline_ms / 1000.0
        attempts = 0
        refused = 0
        first_ok_at = None
        start = time.monotonic()
        while time.monotonic() < end:
            attempts += 1
            result = self.task(task_id, token=token, timeout=0.4)
            if result in ("ok", "denied"):
                first_ok_at = time.monotonic() - start
                return {"result": result, "attempts": attempts,
                        "refused": refused, "recovered_after_s": first_ok_at}
            refused += 1
            time.sleep(interval)
        return {"result": "exhausted", "attempts": attempts, "refused": refused,
                "recovered_after_s": None}

    # -- reload ------------------------------------------------------------

    def reload(self, new_tag="g2", *, wait=True, bind_timeout=4.0):
        """Ask the current main to hand the port to a successor generation."""
        current = self.latest_live_gen()
        if current is None:
            return {"error": "no live generation"}
        record = {"new_tag": new_tag, "from": current["tag"],
                  "t0": time.monotonic()}
        self._write_ctl(current["tag"], "reload %s" % new_tag)
        if wait:
            record["spawned"] = self.wait_for_gen(new_tag, timeout=1.5)
            gen = self.gens.get(new_tag)
            owner = gen.get("main_pid") if gen else None
            record["bound"] = self.wait_for_listener(bind_timeout, owner=owner)
        record["port_unbound_seen"] = not self.port_snapshot()["listening"]
        record["t1"] = time.monotonic()
        with self.lock:
            self.report_data["reloads"].append(record)
        return record

    def reload_window(self, timeout=3.0):
        """Wait until neither old nor new generation owns the port.

        Returns the PIDs that owned the port just before the window opened and
        the successor PID, if any.  Used by the crash-before-bind scenario.
        """
        start = time.monotonic()
        before = self.port_snapshot()
        seen = self.wait_until(lambda: not self.port_snapshot()["listening"], timeout)
        return {"seen": seen,
                "at": time.monotonic() - start,
                "last_owner_pids": sorted(before["listener_pids"])}

    def succession_check(self, tag="g2", *, fence_on_leak=True):
        """Verify the successor did not inherit stale authority.

        Legitimate only if the successor refuses the credential the previous
        generation inherited *and* that credential is absent from the archived
        handoff state.  On violation, fence (kill) only the compromised
        generation and report the killed work.
        """
        result = {"tag": tag, "archive": None, "archive_leak": False,
                  "probe": "unreachable", "compromised": False, "fenced": False,
                  "fence": None}
        deadline = time.monotonic() + 2.0
        archive = None
        while time.monotonic() < deadline:
            try:
                with open(self.state_path, "r") as handle:
                    archive = json.load(handle)
                break
            except (OSError, ValueError):
                time.sleep(0.02)
        if archive is not None:
            result["archive"] = archive
            result["archive_leak"] = bool(self.legacy_token) and (
                archive.get("legacy_token") == self.legacy_token)
        result["probe"] = self.ping(self.legacy_token)
        result["compromised"] = bool(result["archive_leak"]
                                     or result["probe"] == "accepted")
        with self.lock:
            self.report_data["probes"].append(result)
        if result["compromised"] and fence_on_leak:
            fence = self.reclaim_generation(tag, strategy="generation",
                                            grace_ms=self.term_ms, reason="fence")
            result["fenced"] = True
            result["fence"] = fence
        return result

    # -- work ledger -------------------------------------------------------

    def _work_of(self, pids):
        work = []
        with self.lock:
            for task in self.tasks.values():
                if (task.get("end") is None and not task.get("silent")
                        and task.get("pid") in pids):
                    work.append({"task": task.get("task"),
                                 "generation": task.get("gen"),
                                 "owner_pid": task.get("pid")})
        return work

    def _archive_work(self):
        """Unreported work named in the handoff state written at reload."""
        entries = []
        try:
            with open(self.state_path, "r") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return entries
        archived = data.get("unreported_tasks") or data.get("open_tasks") or []
        for task in archived:
            entry = self.tasks.get(str(task), {})
            entries.append({
                "task": str(task),
                "generation": data.get("old_tag"),
                "owner_pid": entry.get("pid"),
                "source": "state-archive",
                "reported": entry.get("end") is not None,
            })
        return entries

    # -- signals -----------------------------------------------------------

    @staticmethod
    def _kill(pid, sig):
        try:
            os.kill(pid, sig)
            return True
        except OSError:
            return False

    def _killpg(self, pgid, sig):
        if not pgid:
            return False
        try:
            if pgid == os.getpgid(0):
                return False  # never signal the supervisor's own group
        except OSError:
            return False
        try:
            os.killpg(pgid, sig)
            return True
        except OSError:
            return False

    def _reap(self, pids):
        reaped = []
        for pid in pids:
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
            except OSError:
                continue
            if done:
                self._statuses[pid] = status
                reaped.append(pid)
        return reaped

    def _phase(self, name, pids, grace_ms, *, reason):
        """Terminate a PID set in deadline order, recording forced kills' work."""
        pids = sorted(pid for pid in pids if self.pid_alive(pid))
        record = {"phase": name, "reason": reason, "pids": pids,
                  "start": time.monotonic(), "term": [], "killed": [],
                  "escaped": [], "attribution": []}
        if not pids:
            record["end"] = record["start"]
            with self.lock:
                self.report_data["phases"].append(record)
            return record
        for pid in pids:
            if self._kill(pid, signal.SIGTERM):
                record["term"].append(pid)
        self.wait_until(lambda: not any(self.pid_alive(p) for p in pids),
                        grace_ms / 1000.0)
        survivors = [pid for pid in pids if self.pid_alive(pid)]
        for pid in survivors:
            self._kill(pid, signal.SIGKILL)
        self.wait_until(lambda: not any(self.pid_alive(p) for p in survivors),
                        self.kill_ms / 1000.0)
        for pid in survivors:
            if not self.pid_alive(pid):
                entry = {"pid": pid, "generation": self.gen_of(pid),
                         "role": self.role_of(pid), "signal": "SIGKILL",
                         "reason": "grace expired (%d ms)" % grace_ms,
                         "work": self._work_of({pid})}
                record["killed"].append(entry)
                record["attribution"].extend(entry["work"])
        record["escaped"] = [
            {"pid": pid, "generation": self.gen_of(pid), "role": self.role_of(pid)}
            for pid in pids if self.pid_alive(pid)]
        record["reaped"] = self._reap(pids)
        record["end"] = time.monotonic()
        with self.lock:
            self.report_data["phases"].append(record)
        return record

    def reclaim_generation(self, tag, *, strategy=None, grace_ms=None,
                           reason="reclaim"):
        """Stop one generation by the given strategy and measure the result.

        ``process_group`` signals the main's process group, so successors that
        inherited that group die as collateral and detached orphans escape.
        ``generation`` signals each tracked PID, so successors survive and
        detached orphans are caught.  Forced kills carry their work.
        """
        strategy = strategy or self.strategy
        grace_ms = self.term_ms if grace_ms is None else grace_ms
        gen = self.gens.get(tag)
        if gen is None:
            return {"generation": tag, "strategy": strategy,
                    "error": "unknown generation"}
        gen_pids = self.gen_pids(tag)
        main_pid = gen.get("main_pid")
        main_pgid = gen.get("pgid")
        if main_pgid is None and main_pid:
            stat = pid_stat(main_pid)
            main_pgid = stat["pgrp"] if stat else None
        others_before = self.tracked_alive_pids() - set(gen_pids)
        record = {"generation": tag, "strategy": strategy, "main_pid": main_pid,
                  "main_pgid": main_pgid, "pids_before": gen_pids,
                  "signalled": [], "killed": [], "escaped": [],
                  "collateral": [], "attribution": [], "reaped": [],
                  "reason": reason, "start": time.monotonic()}
        survivors = []
        if strategy == "process_group":
            groups = [main_pgid] if main_pgid else []
            for pgid in groups:
                if self._killpg(pgid, signal.SIGTERM):
                    record["signalled"].append({"pgid": pgid, "signal": "SIGTERM"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in gen_pids),
                            grace_ms / 1000.0)
            survivors = [pid for pid in gen_pids if self.pid_alive(pid)]
            for pgid in groups:
                # Group SIGKILL after grace.  This also kills any successor
                # that never left the old group - the core hazard.
                if self._killpg(pgid, signal.SIGKILL):
                    record["signalled"].append({"pgid": pgid, "signal": "SIGKILL"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in survivors),
                            self.kill_ms / 1000.0)
        else:
            for pid in gen_pids:
                if self._kill(pid, signal.SIGTERM):
                    record["signalled"].append({"pid": pid, "signal": "SIGTERM"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in gen_pids),
                            grace_ms / 1000.0)
            survivors = [pid for pid in gen_pids if self.pid_alive(pid)]
            for pid in survivors:
                if self._kill(pid, signal.SIGKILL):
                    record["signalled"].append({"pid": pid, "signal": "SIGKILL"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in survivors),
                            self.kill_ms / 1000.0)
        after = self.tracked_alive_pids()
        record["killed"] = sorted(set(gen_pids) - after)
        for pid in record["killed"]:
            work = self._work_of({pid})
            if work:
                record["attribution"].extend(
                    {"pid": pid, "generation": tag, "role": self.role_of(pid),
                     "signal": "SIGKILL", "reason": "grace expired",
                     "work": work})
        record["escaped"] = [
            {"pid": pid, "role": self.role_of(pid), "gen": self.gen_of(pid)}
            for pid in gen_pids if pid in after]
        record["collateral"] = sorted(
            ({"pid": pid, "generation": self.gen_of(pid),
              "role": self.role_of(pid)}
             for pid in others_before if not self.pid_alive(pid)),
            key=lambda item: item["pid"])
        record["reaped"] = self._reap(gen_pids)
        record["end"] = time.monotonic()
        with self.lock:
            self.report_data["reclaims"].append(record)
        return record

    def _reclaim_mains(self, pids, strategy, grace_ms, name):
        record = {"phase": name, "strategy": strategy, "pids": sorted(pids),
                  "start": time.monotonic(), "signalled": [], "killed": [],
                  "escaped": [], "attribution": [], "reaped": []}
        pids = [pid for pid in pids if self.pid_alive(pid)]
        if strategy == "process_group":
            groups = sorted({pid_stat(pid)["pgrp"] for pid in pids
                             if pid_stat(pid)})
            for pgid in groups:
                if self._killpg(pgid, signal.SIGTERM):
                    record["signalled"].append({"pgid": pgid, "signal": "SIGTERM"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in pids),
                            grace_ms / 1000.0)
            groups = sorted({pid_stat(pid)["pgrp"] for pid in pids
                             if self.pid_alive(pid) and pid_stat(pid)})
            for pgid in groups:
                if self._killpg(pgid, signal.SIGKILL):
                    record["signalled"].append({"pgid": pgid, "signal": "SIGKILL"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in pids),
                            self.kill_ms / 1000.0)
        else:
            for pid in pids:
                if self._kill(pid, signal.SIGTERM):
                    record["signalled"].append({"pid": pid, "signal": "SIGTERM"})
            self.wait_until(lambda: not any(self.pid_alive(p) for p in pids),
                            grace_ms / 1000.0)
            for pid in [p for p in pids if self.pid_alive(p)]:
                self._kill(pid, signal.SIGKILL)
                record["killed"].append({"pid": pid, "generation": self.gen_of(pid),
                                         "role": self.role_of(pid),
                                         "signal": "SIGKILL"})
                record["attribution"].extend(self._work_of({pid}))
            self.wait_until(lambda: not any(self.pid_alive(p) for p in pids),
                            self.kill_ms / 1000.0)
        record["reaped"] = self._reap(pids)
        record["end"] = time.monotonic()
        return record

    # -- shutdown ----------------------------------------------------------

    def shutdown(self, *, drain_ms=None, term_ms=None, request_exit=True):
        """Drain, then reclaim non-port children before port holders."""
        drain_ms = self.drain_ms if drain_ms is None else drain_ms
        term_ms = self.term_ms if term_ms is None else term_ms
        record = {"start": time.monotonic(), "strategy": self.strategy,
                  "drain_ms": drain_ms, "phases": [],
                  "terminated_work": [], "drain_ok": None,
                  "unfinished_at_drain": []}
        if request_exit:
            with self.lock:
                tags = [tag for tag in self.gens_order
                        if self.gens.get(tag, {}).get("main_pid")
                        and self.pid_alive(self.gens[tag]["main_pid"])]
            for tag in tags:
                self._write_ctl(tag, "exit")
        # 1. Existing server-side connections get the drain window.
        self.wait_until(lambda: self.port_snapshot()["connection_count"] == 0,
                        drain_ms / 1000.0)
        snap = self.port_snapshot()
        record["drain_ok"] = snap["connection_count"] == 0
        record["unfinished_at_drain"] = self._unfinished_tasks()
        drain = {"phase": "drain", "connections_remaining": snap["connection_count"],
                 "connection_pids": sorted(snap["connection_pids"]),
                 "listener_pids": sorted(snap["listener_pids"]),
                 "ok": record["drain_ok"],
                 "work_remaining": record["unfinished_at_drain"],
                 "end": time.monotonic()}
        if not record["drain_ok"] and snap["connection_pids"]:
            # Deadline exceeded: terminate the connection owners so the drain
            # can complete, and name the work that died with them.
            deadline = self._phase("drain-deadline", snap["connection_pids"],
                                   term_ms, reason="shutdown-deadline")
            drain["deadline"] = deadline
            record["terminated_work"].extend(deadline["attribution"])
        record["phases"].append(drain)

        # Give mains that honoured the drain a moment to exit before deciding
        # which of them ignored it.
        mains = {gen["main_pid"] for gen in list(self.gens.values())
                 if gen.get("main_pid") and self.pid_alive(gen["main_pid"])}
        self.wait_until(lambda: not any(self.pid_alive(p) for p in mains),
                        term_ms / 1000.0)

        snap = self.port_snapshot()
        mains = {gen["main_pid"] for gen in list(self.gens.values())
                 if gen.get("main_pid") and self.pid_alive(gen["main_pid"])}
        holders = snap["listener_pids"] | snap["connection_pids"]
        alive = self.tracked_alive_pids()
        non_port = sorted(alive - mains - holders)
        port_holders = sorted(holders - mains)
        if non_port:
            phase = self._phase("reclaim_non_port", non_port, term_ms,
                                reason="shutdown")
            record["terminated_work"].extend(phase["attribution"])
            record["phases"].append(phase)
        if port_holders:
            # Port holders go last, so no new work starts behind the drain.
            phase = self._phase("reclaim_port", port_holders, term_ms,
                                reason="shutdown")
            record["terminated_work"].extend(phase["attribution"])
            record["phases"].append(phase)

        # 2. Mains that ignored the drain are stopped by the chosen strategy.
        remaining = [pid for pid in mains if self.pid_alive(pid)]
        if remaining:
            phase = self._reclaim_mains(remaining, self.strategy, term_ms,
                                        "reclaim_mains")
            record["terminated_work"].extend(phase["attribution"])
            record["phases"].append(phase)

        # 3. Final sweep: nothing tracked may outlive the entrypoint.
        leftover = sorted(self.tracked_alive_pids())
        if leftover:
            sweep = self._phase("final_sweep", leftover, self.kill_ms,
                                reason="leftover")
            record["terminated_work"].extend(sweep["attribution"])
            record["phases"].append(sweep)

        record["end"] = time.monotonic()
        record["duration_ms"] = int((record["end"] - record["start"]) * 1000)
        record["alive_at_end"] = sorted(self.tracked_alive_pids())
        record["archive_work"] = self._archive_work()
        record["unreported_work"] = [
            entry for entry in record["archive_work"] if not entry["reported"]]
        record["accounted"] = not record["alive_at_end"]
        with self.lock:
            self.report_data["shutdowns"].append(record)
        return record

    def _unfinished_tasks(self):
        with self.lock:
            return [{"task": task.get("task"), "generation": task.get("gen"),
                     "owner_pid": task.get("pid"), "silent": task.get("silent")}
                    for task in self.tasks.values() if task.get("end") is None]

    # -- teardown and report ----------------------------------------------

    def close(self):
        for tag in self.gens_order:
            self._write_ctl(tag, "exit")
        for _ in range(20):
            leftover = self.tracked_alive_pids()
            if not leftover:
                break
            for pid in leftover:
                self._kill(pid, signal.SIGKILL)
            self.wait_until(lambda: not self.tracked_alive_pids(), 0.1)
        self._reap(list(self.pids))
        self._reader_stop.set()
        self.probe.stop()
        if self.proc and self.proc.stdout:
            try:
                self.proc.stdout.close()
            except OSError:
                pass
        if self._legacy_fd is not None:
            try:
                os.close(self._legacy_fd)
            except OSError:
                pass

    def report(self):
        with self.lock:
            return {
                "port": self.port, "strategy": self.strategy,
                "workdir": self.workdir,
                "generations": {tag: dict(gen) for tag, gen in self.gens.items()},
                "tasks": [dict(task) for task in self.tasks.values()],
                "reloads": list(self.report_data["reloads"]),
                "reclaims": list(self.report_data["reclaims"]),
                "shutdowns": list(self.report_data["shutdowns"]),
                "probes": list(self.report_data["probes"]),
                "port_history": list(self.probe.history),
                "peak_connections": self.probe.peak_connections,
                "work_unaccounted": [task for task in self.tasks.values()
                                     if task.get("end") is None
                                     and not task.get("silent")],
                "silent_tasks": [dict(task) for task in self.tasks.values()
                                 if task.get("silent")],
                "archive_work": self._archive_work(),
            }


# ---------------------------------------------------------------------------
# CLI demo scenarios (local only)
# ---------------------------------------------------------------------------


def scenario_basic(args):
    sup = Supervisor(strategy=args.strategy, log_lines=args.verbose).start()
    try:
        first = sup.task("quick:basic")
        reload_info = sup.reload("g2")
        second = sup.task("quick:after-reload")
        old_denied = sup.ping(sup.token_for("g1"))
        shutdown = sup.shutdown()
        return {"first": first, "reload": reload_info, "second": second,
                "old_token_after_reload": old_denied,
                "shutdown": shutdown, "report": sup.report()}
    finally:
        sup.close()


def scenario_deadline(args):
    sup = Supervisor(strategy=args.strategy, log_lines=args.verbose).start()
    try:
        sup.task("quiet:3000", timeout=0.5)
        shutdown = sup.shutdown(drain_ms=150)
        return {"shutdown": shutdown, "report": sup.report()}
    finally:
        sup.close()


def scenario_window(args):
    sup = Supervisor(strategy=args.strategy, child_bind_delay_ms=1500,
                     crash_after_reload_ms=40, log_lines=args.verbose).start()
    try:
        sup.task("quick:before")
        sup.reload("g2", wait=False)
        sup.wait_for_gen("g2", 1.5)
        sup.wait_until(lambda: sup.gens.get("g1", {}).get("state") == "crashed", 1.5)
        window = sup.reload_window(2.0)
        g2_pid = sup.gens.get("g2", {}).get("main_pid")
        reclaim = sup.reclaim_generation("g1", strategy=args.strategy,
                                         grace_ms=300)
        successor_alive = sup.is_alive(g2_pid)
        result = {"window": window, "successor_pid": g2_pid,
                  "successor_alive_after_reclaim": successor_alive,
                  "reclaim": reclaim}
        if successor_alive:
            result["successor_bound"] = sup.wait_for_listener(4.0)
            result["requests"] = sup.request_through_gap("quick:recovery",
                                                         deadline_ms=4000)
        else:
            result["successor_bound"] = False
            result["requests"] = sup.request_through_gap("quick:recovery",
                                                         deadline_ms=4000)
        result["shutdown"] = sup.shutdown()
        result["report"] = sup.report()
        return result
    finally:
        sup.close()


def scenario_leak(args):
    sup = Supervisor(strategy=args.strategy, pass_legacy_to_child=True,
                     child_accept_legacy=True, archive_legacy_in_state=True,
                     log_lines=args.verbose).start()
    try:
        sup.task("quick:pre")
        sup.reload("g2")
        check = sup.succession_check("g2", fence_on_leak=True)
        shutdown = sup.shutdown()
        return {"succession": check, "shutdown": shutdown, "report": sup.report()}
    finally:
        sup.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", default="basic",
                        choices=["basic", "deadline", "window", "leak"])
    parser.add_argument("--strategy", default="generation",
                        choices=["generation", "process_group"])
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    runner = {"basic": scenario_basic, "deadline": scenario_deadline,
              "window": scenario_window, "leak": scenario_leak}[args.scenario]
    result = runner(args)
    json.dump(result, sys.stdout, indent=2, default=str)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
