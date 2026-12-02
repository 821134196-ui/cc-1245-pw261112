#!/usr/bin/env python3
"""Signal-controllable test program used as the supervised workload.

The supervisor (``supervisor.py``) starts this file as a *generation* (one
main process of the container).  The program:

* binds a TCP port supplied by the supervisor and serves requests on it;
* spawns subprocesses: ordinary workers, fd-holding "carriers", and detached
  orphans;
* on ``reload <newtag>`` it closes the listener, archives handoff state,
  spawns a successor generation (optionally after a bind delay) and remains
  alive as the demoted old main;
* reads control lines from ``<SUP_CTL_BASE>.<tag>`` and also accepts
  SIGUSR1 (reload), SIGTERM (drain+exit) and SIGINT (crash);
* emits one ``KEY=VAL,KEY=VAL`` line per event on stdout.

Request protocol (one line per connection)::

    OP=task TASK=<id> TOKEN=<token>
    OP=ping TOKEN=<token>
    OP=stop TOKEN=<token>

Task ids::

    quick            work 0.2s, answer OK, emit result
    hold:<ms>        hold the connection <ms>, emit result
    quiet:<ms>       work <ms>, emit task_end but *not* result
    worker:<ms>      spawn a worker subprocess without the listener fd
    carrier:<ms>     spawn a subprocess that inherits the listening fd
    orphan:<ms>      spawn a detached grandchild that inherits the fd
    probe:<token>    call back into the reload port with <token>
    state            emit the archived handoff state

This is a permissive fixture: options exist to archive or forward an inherited
credential so the supervisor's stale-authority checks can be exercised.  It is
not a hardened service and binds only to 127.0.0.1.
"""

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import traceback

LOCK = threading.RLock()
LISTENERS = {}        # label -> Listener
LIVE = {}             # task id -> server-side connection
UNREPORTED = set()    # quiet tasks, archived at handoff
DEMOTED = False
EXITING = False
DRAINING = False
TAG = "?"
PORT = 0
STATE_PATH = ""
MAIN_TOKEN = ""
LEGACY_FD = 0
TOKENS = set()
PROCS = []


def ms(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def emit(action, **fields):
    parts = ["TAG=%s" % TAG, "ACTION=%s" % action, "PID=%d" % os.getpid()]
    for key in sorted(fields):
        parts.append("%s=%s" % (key.upper(), fields[key]))
    sys.stdout.write(",".join(parts) + "\n")
    sys.stdout.flush()


class Listener:
    """One listening socket plus the thread that accepts on it."""

    def __init__(self, label, sock):
        self.label = label
        self.sock = sock
        self.closing = threading.Event()
        self.thread = None

    def start(self):
        self.sock.settimeout(0.1)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.closing.is_set():
            try:
                conn, _peer = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            if DRAINING:
                # Stop accepting new work while draining, but keep the
                # listener open so its ownership stays visible until exit.
                close_quietly(conn)
                continue
            threading.Thread(target=handle_connection, args=(conn,),
                             daemon=True).start()

    def close(self):
        self.closing.set()
        try:
            # shutdown() releases the port at once; close() alone does not
            # unpick a socket another thread is blocked in accept() on, and a
            # successor that follows would then fail to bind.
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        if self.thread:
            self.thread.join(timeout=0.3)


def close_quietly(conn):
    try:
        conn.close()
    except OSError:
        pass


class Target:
    def __init__(self):
        base = os.environ.get("SUP_CTL_BASE", "")
        self.tag = TAG
        self.ctl = "%s.%s" % (base, TAG) if base else ""
        self.accept_legacy = os.environ.get("SUP_ACCEPT_LEGACY") == "1"
        self.archive_legacy = os.environ.get("SUP_ARCHIVE_LEGACY") == "1"
        self.pass_legacy = os.environ.get("SUP_PASS_LEGACY_TO_CHILD") == "1"
        self.child_accept_legacy = os.environ.get("SUP_CHILD_ACCEPT_LEGACY") == "1"
        self.carry_after_demote = os.environ.get("SUP_CARRY_AFTER_DEMOTE") == "1"
        self.child_bind_delay_ms = ms(os.environ.get("SUP_CHILD_BIND_DELAY_MS"))
        self.crash_after_spawn_ms = ms(os.environ.get("SUP_CRASH_AFTER_SPAWN_MS"))
        self.drain_ms = ms(os.environ.get("SUP_DRAIN_MS")) or 3000
        self.child_tag = os.environ.get("SUP_CHILD_TAG") or "child"
        self.next_token = os.environ.get("SUP_NEXT_TOKEN", "")
        self.ctl_pos = 0
        self.reload_lock = threading.Lock()
        self.reloading = False

    # -- lifecycle ---------------------------------------------------------

    def run(self):
        TOKENS.add(MAIN_TOKEN)
        if self.accept_legacy and LEGACY_FD:
            TOKENS.add(self.legacy_value())
        emit("start", ppid=os.getppid(), pgid=os.getpgrp(),
             supervisor=os.environ.get("SUP_SUPERVISOR", ""),
             main_token_len=len(MAIN_TOKEN), legacy_fd=LEGACY_FD or "none")
        signal.signal(signal.SIGUSR1,
                      lambda *a: self.command("reload %s" % self.child_tag))
        signal.signal(signal.SIGTERM, lambda *a: self.command("exit"))
        signal.signal(signal.SIGINT, lambda *a: self.command("crash"))
        if self.ctl:
            threading.Thread(target=self.control_loop, daemon=True).start()
        delay = ms(os.environ.get("SUP_BIND_DELAY_MS"))
        if delay:
            emit("bind_wait", delay_ms=delay)
            time.sleep(delay / 1000.0)
        try:
            self.bind_listener()
        except OSError as exc:
            emit("listen_failed", port=PORT, err=exc)
            return 1
        while not EXITING:
            time.sleep(0.05)
        return 0

    def bind_listener(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.bind(("127.0.0.1", PORT))
        sock.listen(64)
        listener = Listener("main", sock)
        with LOCK:
            LISTENERS["main"] = listener
        listener.start()
        emit("listen", port=PORT, label="main")

    def close_listeners(self, reason):
        listeners = list(LISTENERS.items())
        LISTENERS.clear()
        for label, listener in listeners:
            listener.close()
            emit("listen_closed", port=PORT, label=label, reason=reason)

    def close_listener(self, label, reason):
        with LOCK:
            listener = LISTENERS.pop(label, None)
        if listener is not None:
            listener.close()
            emit("listen_closed", port=PORT, label=label, reason=reason)

    # -- control -----------------------------------------------------------

    def control_loop(self):
        while not EXITING:
            try:
                try:
                    with open(self.ctl, "r") as handle:
                        data = handle.read()
                except OSError:
                    data = ""
                fresh = data[self.ctl_pos:]
                if fresh:
                    self.ctl_pos = len(data)
                    for line in fresh.splitlines():
                        line = line.strip()
                        if line:
                            self.command(line)
                else:
                    time.sleep(0.02)
            except Exception:  # noqa: BLE001 - a control reader must not die
                traceback.print_exc()
                time.sleep(0.1)

    def command(self, line):
        words = line.split()
        if not words:
            return
        cmd = words[0]
        emit("control", cmd=line)
        if cmd == "reload":
            self.reload(words[1] if len(words) > 1 else self.child_tag)
        elif cmd == "release":
            self.close_listeners("control")
        elif cmd == "exit":
            self.exit_after_drain(int(words[1]) if len(words) > 1 else 0)
        elif cmd == "crash":
            self.crash(137)
        elif cmd == "carry":
            self.spawn_carrier(ms(words[1]) if len(words) > 1 else 8000)

    # -- reload and demotion ----------------------------------------------

    def reload(self, new_tag):
        global DEMOTED
        with self.reload_lock:
            if self.reloading:
                return
            self.reloading = True
        emit("reload_start", new_tag=new_tag, demoted=int(DEMOTED))
        self.close_listeners("reload")
        if self.carry_after_demote:
            # The demoted main leaves a carrier holding the fd while the
            # successor is still starting: the supervisor must terminate the
            # carrier and not the successor.
            self.spawn_carrier(8000)
        archived = self.write_state(new_tag)
        DEMOTED = True
        emit("demoted", new_tag=new_tag, archived=archived, live_tasks=len(LIVE))
        self.spawn_child(new_tag)
        if self.crash_after_spawn_ms:
            threading.Timer(self.crash_after_spawn_ms / 1000.0,
                            lambda: self.crash(137)).start()

    def write_state(self, new_tag):
        payload = {
            "old_tag": self.tag,
            "new_tag": new_tag,
            "port": PORT,
            "open_tasks": sorted(LIVE),
            "unreported_tasks": sorted(UNREPORTED | set(LIVE)),
            "legacy_token": self.legacy_value() if self.archive_legacy else "",
        }
        if not STATE_PATH:
            return 0
        try:
            tmp = STATE_PATH + ".tmp"
            with open(tmp, "w") as handle:
                json.dump(payload, handle)
            os.replace(tmp, STATE_PATH)
        except OSError as exc:
            emit("state_archive_failed", err=exc)
            return 0
        emit("state_archived", path=STATE_PATH,
             leaked_legacy=int(bool(payload["legacy_token"])))
        return 1

    def legacy_value(self):
        if not LEGACY_FD:
            return ""
        try:
            with open("/proc/self/fd/%d" % LEGACY_FD) as handle:
                return handle.read().strip()
        except OSError:
            return ""

    def spawn_child(self, new_tag):
        env = dict(os.environ)
        env.update({
            "SUP_TAG": new_tag,
            "SUP_PORT": str(PORT),
            "SUP_BIND_DELAY_MS": str(self.child_bind_delay_ms),
            "SUP_MAIN_TOKEN": self.next_token,
            "SUP_NEXT_TOKEN": "",
            "SUP_CHILD_TAG": "",
            "SUP_CHILD_BIND_DELAY_MS": "0",
            # Poisoning knobs; every scenario leaves them off by default.
            "SUP_ACCEPT_LEGACY": "1" if self.child_accept_legacy else "0",
            "SUP_ARCHIVE_LEGACY": os.environ.get("SUP_CHILD_ARCHIVE_LEGACY", "0"),
            "SUP_PASS_LEGACY_TO_CHILD": "0",
            "SUP_CARRY_AFTER_DEMOTE": "0",
            "SUP_CRASH_AFTER_SPAWN_MS": "0",
            # The fd number is meaningless in the child unless it is passed.
            "SUP_LEGACY_FD": "0",
        })
        fds = []
        if self.pass_legacy and LEGACY_FD:
            fds.append(LEGACY_FD)
            env["SUP_LEGACY_FD"] = str(LEGACY_FD)
        try:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.abspath(__file__)],
                env=env, stdout=sys.stdout.fileno(), stderr=sys.stderr.fileno(),
                close_fds=True, pass_fds=tuple(fds), start_new_session=False)
        except OSError as exc:
            emit("child_spawn_failed", new_tag=new_tag, err=exc)
            return
        PROCS.append(proc)
        emit("child_spawned", new_tag=new_tag, child_pid=proc.pid,
             passed_fds=len(fds))
        threading.Thread(target=self._watch_child, args=(proc, new_tag),
                         daemon=True).start()

    def _watch_child(self, proc, new_tag):
        code = proc.wait()
        emit("child_exited", new_tag=new_tag, child_pid=proc.pid, code=code)

    # -- requests ----------------------------------------------------------

    def reply(self, conn, text):
        conn.sendall((text + "\n").encode())

    def handle_connection(self, conn):
        conn.settimeout(60.0)
        line = read_line(conn)
        if line is None:
            close_quietly(conn)
            return
        request = parse_fields(line)
        op = request.get("op", "")
        token = request.get("token", "")
        task = request.get("task", "")
        if op == "ping":
            self.reply(conn, "PONG" if token in TOKENS else "DENIED")
            close_quietly(conn)
            return
        if op == "stop":
            authorised = token in TOKENS
            self.reply(conn, "STOPPED" if authorised else "DENIED")
            close_quietly(conn)
            if authorised:
                self.close_listener("main", "stop")
            return
        if op != "task" or not task:
            self.reply(conn, "ERR")
            close_quietly(conn)
            return
        if token not in TOKENS:
            emit("token_denied", token_class=self.role(token))
            self.reply(conn, "DENIED")
            close_quietly(conn)
            return
        with LOCK:
            LIVE[task] = conn
        emit("task_begin", task=task, token_class=self.role(token),
             where=os.getpid(), demoted=int(DEMOTED))
        threading.Thread(target=self.run_task, args=(conn, task),
                         daemon=True).start()

    def role(self, token):
        if not token:
            return "none"
        if token == MAIN_TOKEN:
            return "main"
        if self.accept_legacy and token == self.legacy_value():
            return "legacy"
        return "foreign"

    def run_task(self, conn, task):
        kind, _, arg = task.partition(":")
        outcome = "ok"
        try:
            if kind == "quick":
                time.sleep(0.2)
            elif kind in ("hold", "quiet"):
                time.sleep(ms(arg) / 1000.0)
                if kind == "quiet":
                    UNREPORTED.add(task)
            elif kind == "worker":
                self.spawn_role("worker", ms(arg), inherit_listener=False)
                outcome = "worker_spawned"
            elif kind == "carrier":
                self.spawn_role("carrier", ms(arg), inherit_listener=True)
                outcome = "carrier_spawned"
            elif kind == "orphan":
                self.spawn_role("orphan", ms(arg), inherit_listener=True,
                                detached=True)
                outcome = "orphan_spawned"
            elif kind == "probe":
                outcome = self.probe(arg)
            elif kind == "state":
                outcome = self.read_state()
        except Exception:  # noqa: BLE001 - fixture keeps serving
            traceback.print_exc()
            outcome = "failed"
        finally:
            with LOCK:
                LIVE.pop(task, None)
        if kind == "quiet":
            # Completes without a RESULT line; task_end keeps accounting honest.
            emit("task_end", task=task, demoted=int(DEMOTED))
        else:
            emit("result", task=task, outcome=outcome, demoted=int(DEMOTED))
        try:
            self.reply(conn, "OK")
        except OSError:
            pass
        close_quietly(conn)

    def probe(self, token):
        try:
            conn = socket.create_connection(("127.0.0.1", PORT), timeout=3)
            conn.sendall(("OP=ping TOKEN=%s\n" % token).encode())
            reply = conn.recv(256)
            close_quietly(conn)
        except OSError:
            return "probe_unreachable"
        return "accepted" if b"PONG" in reply else "denied"

    def read_state(self):
        try:
            with open(STATE_PATH) as handle:
                return "state:%s" % json.dumps(json.load(handle), sort_keys=True)
        except (OSError, ValueError):
            return "no_state"

    # -- subprocesses ------------------------------------------------------

    def spawn_role(self, role, hold_ms, *, inherit_listener, detached=False):
        env = dict(os.environ)
        env.update({"SUP_TAG": self.tag, "SUP_PORT": str(PORT),
                    "SUP_ROLE": role, "SUP_HOLD_MS": str(hold_ms),
                    "SUP_CTL_BASE": "", "SUP_MAIN_TOKEN": "",
                    "SUP_LEGACY_FD": "0", "SUP_STATE": ""})
        fds = []
        if inherit_listener:
            listener = LISTENERS.get("main")
            if listener is not None:
                fds.append(listener.sock.fileno())
        proc = subprocess.Popen(
            [sys.executable, "-I", os.path.abspath(__file__), role],
            env=env, stdout=sys.stdout.fileno(), stderr=sys.stderr.fileno(),
            close_fds=True, pass_fds=tuple(fds), start_new_session=detached)
        PROCS.append(proc)
        emit("%s_spawned" % role, pid=proc.pid, hold_ms=hold_ms,
             inherited_listener=int(bool(fds)))
        threading.Thread(target=self._watch_child, args=(proc, ""),
                         daemon=True).start()
        return proc

    def spawn_carrier(self, hold_ms):
        self.spawn_role("carrier", hold_ms, inherit_listener=True)

    # -- exit --------------------------------------------------------------

    def exit_after_drain(self, code=0):
        global EXITING, DRAINING
        if EXITING:
            return
        DRAINING = True
        emit("drain_start", deadline_ms=self.drain_ms, live_tasks=len(LIVE))
        self.close_listeners("exit")
        deadline = time.monotonic() + self.drain_ms / 1000.0
        while LIVE and time.monotonic() < deadline and not EXITING:
            time.sleep(0.02)
        unfinished = sorted(LIVE)
        if unfinished:
            code = 75
        emit("drain_end", unfinished=len(unfinished),
             tasks=";".join(unfinished), code=code)
        EXITING = True
        emit("exit", code=code)
        sys.stdout.flush()
        os._exit(code)

    def crash(self, code):
        global EXITING
        if EXITING:
            return
        EXITING = True
        emit("crash", code=code)
        sys.stdout.flush()
        os._exit(code)


def read_line(conn, limit=4096):
    data = b""
    while len(data) < limit:
        try:
            chunk = conn.recv(1)
        except OSError:
            return None
        if not chunk:
            return None
        if chunk == b"\n":
            return data.decode("utf-8", "replace")
        data += chunk
    return data.decode("utf-8", "replace")


def parse_fields(line):
    fields = {}
    for token in line.strip().split():
        if "=" in token:
            key, _, value = token.partition("=")
            fields[key.lower()] = value
    return fields


def role_worker():
    hold_ms = ms(os.environ.get("SUP_HOLD_MS"))
    emit("worker_start", hold_ms=hold_ms)
    time.sleep(hold_ms / 1000.0)
    emit("worker_done")
    return 0


def role_carrier():
    hold_ms = ms(os.environ.get("SUP_HOLD_MS"))
    emit("carrier_start", hold_ms=hold_ms, pgid=os.getpgrp())
    time.sleep(hold_ms / 1000.0)
    emit("carrier_done")
    return 0


def role_orphan():
    hold_ms = ms(os.environ.get("SUP_HOLD_MS"))
    emit("orphan_start", hold_ms=hold_ms, pgid=os.getpgrp(),
         session=os.getsid(0))
    time.sleep(hold_ms / 1000.0)
    emit("orphan_done")
    return 0


def main():
    global TAG, PORT, STATE_PATH, MAIN_TOKEN, LEGACY_FD
    parser = argparse.ArgumentParser()
    parser.add_argument("role", nargs="?", default="main")
    args = parser.parse_args()
    TAG = os.environ.get("SUP_TAG", "?")
    PORT = ms(os.environ.get("SUP_PORT"))
    STATE_PATH = os.environ.get("SUP_STATE", "")
    MAIN_TOKEN = os.environ.get("SUP_MAIN_TOKEN", "")
    LEGACY_FD = ms(os.environ.get("SUP_LEGACY_FD"))
    if LEGACY_FD:
        os.set_inheritable(LEGACY_FD, True)
    role = args.role
    if role == "worker":
        return role_worker()
    if role == "carrier":
        return role_carrier()
    if role == "orphan":
        return role_orphan()
    return Target().run()


if __name__ == "__main__":
    sys.exit(main())
