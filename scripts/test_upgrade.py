"""End-to-end Docker upgrade drill in a unique temporary project, loopback port 18446."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

ZIP = Path(__file__).resolve().parents[1]/"release/Emberwatch-observation.zip"
DRILL = """
import hashlib, json, os, sys
from pathlib import Path
from unittest.mock import patch
import upgrade as u
asset = Path(sys.argv[1])
project = os.environ['COMPOSE_PROJECT_NAME']
initial = u.config()['volumes']['observation-data']['name']
secret = Path('.env').read_bytes()
def query(sql):
    return u.compose('exec','-T','backend','python','-c',
        'import sqlite3;db=sqlite3.connect("/data/cyberdefense.db");print(db.execute('+repr(sql)+').fetchall());db.commit()',capture=True)
query("INSERT INTO settings (key,value) VALUES ('upgrade-drill','12345')")
def upgrade(fail):
    release = dict(tag='trial'+str(fail),published='2026',id=1+int(fail),
                   sha256=hashlib.sha256(asset.read_bytes()).hexdigest())
    def fetch(url, limit):
        if url.endswith('.sha256'):
            return (release['sha256']+'  '+u.ZIP).encode()
        return asset.read_bytes()
    start = u.start
    def checked(project, volume, tags):
        start(project, volume, tags)
        if u.GATE.exists() and volume == json.loads(u.PENDING.read_text())['new']:
            import urllib.request, urllib.error
            try:
                urllib.request.urlopen('http://127.0.0.1:18446/api/session')
            except urllib.error.HTTPError as e:
                assert e.code == 503, e.code
            else:
                raise AssertionError('API open during upgrade')
            if fail:
                query("UPDATE settings SET value='999' WHERE key='upgrade-drill'")
                raise RuntimeError('Injected failure after migration')
    with patch.object(u,'fetch',fetch),patch.object(u,'start',checked):
        if sys.platform == "linux" and not fail:
            with patch.object(u,"latest",return_value=release), patch.object(sys,"argv",["upgrade.py","--prerelease"]):
                u.main()
                with patch.object(u,"upgrade",side_effect=AssertionError("reinstalled unchanged build")):
                    u.main()
        else:
            u.upgrade(release)
u.STORE.mkdir(mode=0o700, exist_ok=True)
os.umask(0o077)
upgrade(False)
volume = u.config()['volumes']['observation-data']['name']
assert volume != initial and u.CURRENT.exists()
assert '12345' in query("SELECT value FROM settings WHERE key='upgrade-drill'")
assert not u.GATE.exists() and Path('.env').read_bytes()==secret
assert not u.PENDING.exists()
print('Verified data and settings on new volume',flush=True)
try:
    upgrade(True)
except RuntimeError as e:
    if str(e)!='Injected failure after migration':
        raise
else:
    raise AssertionError('Expected rollback')
u.check_running(project,volume)
assert '12345' in query("SELECT value FROM settings WHERE key='upgrade-drill'")
assert not u.GATE.exists() and not u.PENDING.exists() and Path('.env').read_bytes()==secret
assert json.loads(u.CURRENT.read_text())['tag']=='trialFalse'
assert len(list(u.STORE.glob('*/data.aegis'))) == 2
print('PASS rollback, health, unchanged settings and original volume selection',flush=True)
"""


def main():
    if not __debug__:
        raise RuntimeError("Assertions required")
    with tempfile.TemporaryDirectory(prefix="ember-upgrade-") as tmp:
        root = Path(tmp)
        project = "ewdrill"+secrets.token_hex(6)
        with ZipFile(sys.argv[1] if len(sys.argv)>1 else ZIP) as archive:
            archive.extractall(root)
        shutil.copyfile(ZIP.parents[1]/"scripts/upgrade.py", root/"upgrade.py")
        env = {k:v for k,v in os.environ.items() if not k.startswith(("AEGIS_", "EMBER_", "COMPOSE_"))}
        env.update(COMPOSE_PROJECT_NAME=project, AEGIS_PORT="18446", AEGIS_ORIGIN="http://127.0.0.1:18446",
                   EMBER_ADMIN_EMAIL="upgrade@example.org", PYTHONDONTWRITEBYTECODE="1")
        def run(*args, **kw):
            subprocess.run(args, env=env, cwd=root, check=True, **kw)
        try:
            run(sys.executable, "scripts/deploy.py", "init")
            run(sys.executable, "scripts/deploy.py", "up")
            if os.environ.get("EMBER_UI_DRILL")=="1":
                run(sys.executable, "-u", str(Path(__file__).resolve().with_name("test_update_ui.py")), str(ZIP))
            else:
                run(sys.executable, "-u", "-c", DRILL, str(ZIP))
        finally:
            run("docker", "compose", "down", "--volumes", "--rmi", "local")
            subprocess.run(["docker","volume","rm",project+"_observation-data"],capture_output=True)
            for backup in (root/".ember-upgrades").glob("*/metadata.json"):
                state=json.loads(backup.read_text())
                if state["project"]==project:
                    subprocess.run(["docker","volume","rm",state["new"]],capture_output=True)
                    for image in [*state["candidate"].values(),*state["saved"].values()]:
                        subprocess.run(["docker","image","rm",image],capture_output=True)


if __name__=="__main__":
    main()
