"""Local Linux update supervisor. Run as the Docker operator outside the application."""
import datetime as dt
import fcntl
import json
import os
import socket
import struct
import threading
import time
from pathlib import Path

import upgrade as u

STATE = u.STORE/"manager.json"
CONTROL = u.STORE/"control"
SOCKET = CONTROL/"manager.sock"


def current():
    return json.loads(u.CURRENT.read_text()) if u.CURRENT.exists() else {}


def newer(candidate, installed):
    if candidate["sha256"] == installed.get("sha256"):
        return False
    if candidate["tag"] == installed.get("tag"):
        raise ValueError("Release was replaced")
    return (candidate["published"], candidate["id"]) > (installed.get("published", ""), installed.get("id", 0))


def validate(req):
    action = req.get("action")
    keys = {"check":{"preview"}, "schedule":{"enabled","hour","minute","preview"},
            "upgrade":{"target"}, "rollback":{"target"}, "status":set()}
    if action not in keys:
        return False
    required = {"actor","action"} | keys[action]
    if action != "status":
        required.add("revision")
    if set(req) != required:
        return False
    actor = req["actor"]
    return (isinstance(actor,str) and actor.isprintable() and 0 < len(actor) <= 320
            and type(req.get("revision",0)) is int
            and type(req.get("enabled",False)) is bool and type(req.get("preview",False)) is bool
            and type(req.get("hour",0)) is int and 0 <= req.get("hour",0) < 24
            and type(req.get("minute",0)) is int and 0 <= req.get("minute",0) < 60
            and isinstance(req.get("target",""),str))


class Manager:
    def __init__(self):
        self.lock = threading.RLock()
        self.data = json.loads(STATE.read_text()) if STATE.exists() else dict(
            revision=0, schedule=dict(enabled=False,hour=3,minute=0,preview=False),
            history=[], job=None, checked=None, candidate=None)
        if (self.data["job"] or {}).get("status") == "running":
            self.data.update(candidate=None)
            self.data["schedule"]["enabled"] = False
            self.event("recovery","host","failed","Host restarted. Check the installed version before retrying.")

    def event(self, action, actor, status, message):
        row = dict(action=action, actor=actor, status=status, message=message, at=time.time())
        self.data.update(revision=self.data["revision"]+1, job=row, history=[row,*self.data["history"][:9]])
        u.write_json(STATE,self.data)
        with (u.STORE/"updates.jsonl").open("a") as log:
            print(json.dumps(row), file=log, flush=True)
            os.fsync(log.fileno())

    def view(self):
        installed = current()
        candidate = self.data["candidate"] or {}
        return dict(online=True, checked_preview=self.data.get("preview",False), current=installed.get("tag"), rollback=(installed.get("previous") or {}).get("tag"),
                    available=candidate.get("tag") if self.data.get("baseline")==installed.get("sha256") else None,
                    **{k:self.data[k] for k in ("revision","schedule","checked","job","history")})

    def dispatch(self, req):
        if not validate(req):
            return {"error":"Invalid update request."}
        with self.lock:
            action, actor = req["action"], req["actor"]
            view = self.view()
            if action=="status":
                return view
            if req["revision"] != view["revision"] or (view["job"] or {}).get("status")=="running":
                return {"error":"Update state changed. Refresh and try again."}
            if u.PENDING.exists():
                return {"error":"Host recovery required. Contact the installation owner."}
            if action=="schedule":
                self.data["schedule"] = {k:req[k] for k in ("enabled","hour","minute","preview")}
                channel = "including prereleases" if req["preview"] else "stable releases only"
                detail = f"Daily at {req['hour']:02d}:{req['minute']:02d} UTC, {channel}."
                self.event(action,actor,"succeeded",detail if req["enabled"] else "Automatic updates disabled.")
                return self.view()
            if action in ("rollback","upgrade"):
                expected = view["rollback" if action=="rollback" else "available"]
                if not expected or expected != req["target"]:
                    return {"error":"Release changed. Check for updates again."}
                if action=="rollback":
                    self.data["schedule"]["enabled"] = False
            self.launch(action,actor,req.get("preview",False))
            return self.view()

    def launch(self, action, actor, preview):
        installed = current()
        selection = self.data["candidate"]
        if action=="rollback":
            selection = installed.get("previous")
        self.data["candidate"] = None
        self.event(action,actor,"running","Checking GitHub releases." if action in ("check","scheduled")
                   else "Preparing backup, migration and health checks.")
        threading.Thread(target=self.execute,args=(action,actor,preview,installed,selection)).start()

    def execute(self, action, actor, preview, installed, selection):
        message = "Check GitHub connectivity and release availability for this channel."
        result = "failed"
        try:
            with (u.STORE/"lock").open("a") as lease:
                fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
                if current()!=installed or u.PENDING.exists():
                    raise RuntimeError("Installation changed")
                if action in ("check","scheduled"):
                    candidate = u.latest(preview)
                    selection = candidate if newer(candidate,installed) else None
                    with self.lock:
                        self.data.update(checked=time.time(),baseline=installed.get("sha256"),preview=preview)
                        if action=="check":
                            self.data.update(candidate=selection,preview=preview)
                    message = "Available release " + selection["tag"] if selection else "No newer release in this channel."
                elif action=="upgrade":
                    message = "Release changed or unavailable. Check for updates again."
                    if u.latest(self.data["preview"]) != selection or not newer(selection,installed):
                        raise ValueError("Stale selection")
                if selection and action!="check":
                    message = "Installation failed. Inspect host logs and verify the previous version before retrying."
                    u.upgrade(selection, reverse=action=="rollback")
                    message = "Healthy on " + selection["tag"] + (". Automatic updates paused." if action=="rollback" else ".")
                result = "succeeded"
        except u.NoRelease:
            if action in ("check","scheduled"):
                with self.lock:
                    self.data.update(checked=time.time(),preview=preview)
                message = "No releases published for this channel."
                result = "succeeded"
        except Exception as exc:
            print("Update failed", type(exc).__name__, flush=True)
            if u.PENDING.exists():
                message = "Recovery incomplete. Ask the installation owner to inspect the host."
        with self.lock:
            self.event(action,actor,result,message)

    def tick(self, now):
        with self.lock:
            timer = self.data["schedule"]
            if not timer["enabled"] or (timer["hour"],timer["minute"])!=(now.hour,now.minute):
                return
            day = now.date().isoformat()
            if self.data.get("last_day")==day or (self.data["job"] or {}).get("status")=="running" or u.PENDING.exists():
                return
            self.data["last_day"]=day
            self.launch("scheduled","scheduler",timer["preview"])


def serve():
    os.umask(0o077)
    with (u.STORE/"manager.lock").open("a") as lease, socket.socket(socket.AF_UNIX) as server:
        fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with (u.STORE/"lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            u.recover()
        manager = Manager()
        CONTROL.mkdir(exist_ok=True)
        CONTROL.chmod(0o755)
        SOCKET.unlink(missing_ok=True)
        server.bind(str(SOCKET))
        # Only this directory is mounted read-only into the backend. Its parent is private.
        SOCKET.chmod(0o666)
        server.listen(16)
        server.settimeout(2)
        while True:
            manager.tick(dt.datetime.now(dt.timezone.utc))
            try:
                conn,_ = server.accept()
            except TimeoutError:
                continue
            with conn:
                try:
                    conn.settimeout(2)
                    _,uid,_ = struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=10001:
                        continue
                    with conn.makefile("rb") as stream:
                        line=stream.readline(4097)
                    if len(line)>4096 or not line.endswith(b"\n"):
                        continue
                    reply=manager.dispatch(json.loads(line))
                    conn.sendall(json.dumps(reply).encode()+b"\n")
                except (OSError, ValueError, TypeError, AttributeError, RecursionError):
                    continue


if __name__=="__main__":
    serve()
