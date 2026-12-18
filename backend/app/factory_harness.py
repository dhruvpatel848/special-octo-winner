"""Isolated execution harness for generated agents.

Executed as:  python -I -S factory_harness.py <workdir> <mode>
  -I  isolated mode (ignores env vars / user site)   -S  no site-packages (stdlib only)
Defence in depth inside the child process:
  * restricted builtins (no open/eval/exec/compile, guarded __import__)
  * PEP 578 audit hook that blocks sockets, subprocesses, file writes/opens, ctypes, registry access
  * the parent enforces wall-clock timeout + RSS memory ceiling and passes no secrets in the environment
"""
import builtins
import json
import sys

ALLOWED_IMPORTS = {"re", "typing", "json", "datetime", "ipaddress"}
BANNED_PREFIXES = ("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "urllib.",
                   "http.", "ctypes.", "winreg.", "os.remove", "os.rename", "os.mkdir", "os.rmdir", "shutil.", "os.chmod",
                   "os.putenv", "os.unsetenv", "webbrowser.", "ftplib.", "smtplib.", "telnetlib.", "_winapi.")
SAFE_BUILTINS = {n: getattr(builtins, n) for n in (
    "abs", "all", "any", "bool", "dict", "enumerate", "filter", "float", "frozenset", "int", "isinstance", "len", "list",
    "map", "max", "min", "range", "reversed", "round", "set", "sorted", "str", "sum", "tuple", "zip", "ValueError",
    "KeyError", "TypeError", "Exception", "None", "True", "False", "print", "hasattr")}


def main() -> None:
    workdir, mode = sys.argv[1], sys.argv[2]
    with open(workdir + "/agent.py", encoding="utf-8") as f:
        code = f.read()
    with open(workdir + "/input.json", encoding="utf-8") as f:
        payload = json.load(f)
    import datetime, ipaddress, re, typing  # noqa: E401,F401  pre-load allowed modules before arming
    re.compile(r"warmup\d+").match("warmup1")

    violations: list[str] = []
    armed = {"on": False}

    def hook(event: str, args: tuple) -> None:
        if not armed["on"]:
            return
        if event.startswith(BANNED_PREFIXES) or event in ("open", "os.listdir", "os.scandir", "glob.glob"):
            violations.append(event)
            raise PermissionError(f"sandbox violation: {event}")
        if event == "import":
            top = str(args[0]).split(".")[0]
            if top not in ALLOWED_IMPORTS and not top.startswith(("_", "sre", "enum", "functools", "collections", "encodings", "copyreg")):
                violations.append(f"import {args[0]}")
                raise PermissionError(f"sandbox violation: import {args[0]}")

    real_import = builtins.__import__

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name.split(".")[0] not in ALLOWED_IMPORTS:
            violations.append(f"import {name}")
            raise PermissionError(f"import of '{name}' not permitted")
        return real_import(name, globals, locals, fromlist, level)

    sys.addaudithook(hook)
    armed["on"] = True
    # canary: prove egress is blocked inside the sandbox
    canary = {}
    try:
        real_import("socket").socket()
        canary["network_egress_blocked"] = False
    except Exception as e:  # noqa: BLE001
        canary["network_egress_blocked"] = True
        canary["network_block_reason"] = str(e)[:80]
    try:
        open(workdir + "/agent.py")  # noqa: SIM115
        canary["filesystem_blocked"] = False
    except Exception:
        canary["filesystem_blocked"] = True
    violations.clear()

    ns = {"__builtins__": {**SAFE_BUILTINS, "__import__": guarded_import, "__build_class__": builtins.__build_class__},
          "__name__": "generated_agent"}
    out: dict = {"canary": canary}
    try:
        exec(compile(code, "agent.py", "exec"), ns)  # noqa: S102 - this IS the sandbox
    except Exception as e:  # noqa: BLE001
        out.update(load_error=f"{e.__class__.__name__}: {e}", violations=violations)
        print(json.dumps(out))
        return
    parse = ns.get("parse")
    if mode == "test":
        results = []
        for fx in payload["fixtures"]:
            try:
                actual = parse(fx["input"])
                passed = actual == fx["expected"]
                results.append({"id": fx["id"], "category": fx["category"], "passed": passed, "actual": actual,
                                "expected": fx["expected"]})
            except Exception as e:  # noqa: BLE001
                results.append({"id": fx["id"], "category": fx["category"], "passed": False, "error": f"{e.__class__.__name__}: {e}"})
        out["tests"] = results
    else:
        rows = []
        for item in payload["events"]:
            try:
                rows.append({"id": item["id"], "parsed": parse(item["raw"])})
            except Exception as e:  # noqa: BLE001
                rows.append({"id": item["id"], "parsed": None, "error": str(e)})
        out["results"] = rows
    out["violations"] = violations
    print(json.dumps(out, default=str))


if __name__ == "__main__":
    main()
