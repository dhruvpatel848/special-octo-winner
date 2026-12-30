"""Linux end-to-end browser drill. Only the public release feed is intercepted."""
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from zipfile import ZipFile

import pyotp
from playwright.sync_api import sync_playwright, expect


def feed():
    sys.path.insert(0,str(Path.cwd()/"scripts"))
    import upgrade_manager as host
    u=host.u
    old=Path(sys.argv[2]).read_bytes()
    stream=io.BytesIO(old)
    with ZipFile(stream,"a") as archive:
        archive.comment=b"upgrade drill"
    assets={"ui-base":old,"ui-new":stream.getvalue()}
    def release(tag):
        return dict(tag=tag,id=1 if tag=="ui-base" else 2,published="2026",
                    sha256=hashlib.sha256(assets[tag]).hexdigest())
    def fetch(url,limit):
        tag=url.split("/")[-2]
        if url.endswith(".sha256"):
            return (release(tag)["sha256"]+"  "+u.ZIP).encode()
        return assets[tag]
    u.write_json(u.CURRENT,release("ui-base"))
    u.latest=lambda preview: release("ui-new" if preview else "ui-base")
    u.fetch=fetch
    host.serve()


def browser():
    origin=os.environ["AEGIS_ORIGIN"]
    email=os.environ["EMBER_ADMIN_EMAIL"]
    token=next(line.split("=",1)[1] for line in Path(".env").read_text().splitlines()
               if line.startswith("AEGIS_ADMIN_TOKEN="))
    with sync_playwright() as pw:
        browser=pw.chromium.launch()
        page=browser.new_page()
        def request(path,**body):
            res=page.request.post(origin+"/api/auth/"+path,headers={"Origin":origin},data=body)
            assert res.ok, res.status
            return res.json()
        pair=request("enroll",email=email,password=secrets.token_urlsafe(32),code=token)
        assert request("confirm",email=email,ticket=pair["ticket"],code=pyotp.TOTP(pair["secret"]).now())["authenticated"]
        page.goto(origin+"/settings")
        panel=page.locator("#settings-Updates")
        def button(label):
            panel.get_by_role("button",name=label,exact=True).click()
        def status():
            response=page.request.get(origin+"/api/integrations/updates")
            assert response.ok, response.status
            return response.json()
        try:
            page.get_by_role("button",name="Updates",exact=True).click()
            expect(panel.get_by_text("Host connected")).to_be_visible(timeout=20000)
            panel.get_by_label("Automatic updates",exact=True).check()
            when=(dt.datetime.now(dt.timezone.utc)+dt.timedelta(hours=3)).strftime("%H:%M")
            panel.get_by_label("Daily time (UTC)").fill(when)
            panel.get_by_label("Allow scheduled prereleases").check()
            button("Save schedule")
            window = panel.locator("fieldset").filter(has_text="Maintenance window")
            expect(window.get_by_text("Daily at "+when+" UTC", exact=True)).to_be_visible(timeout=20000)
            assert status()["schedule"]["enabled"]
            panel.get_by_label("Include prereleases").check()
            button("Check for updates")
            button("Upgrade")
            button("Confirm upgrade")
            expect(panel.get_by_text("Previous release · ui-base",exact=True)).to_be_visible(timeout=300000)
            assert status()["current"]=="ui-new"
            button("Roll back")
            button("Confirm rollback")
            expect(panel.get_by_text("Healthy on ui-base.",exact=False).first).to_be_visible(timeout=300000)
            result=status()
            assert result["current"]=="ui-base" and not result["schedule"]["enabled"]
            assert not page.request.get(origin+"/api/enforcement").json()["live"]
            print("PASS authenticated browser schedule, update, reconnect, manual rollback and schedule pause")
        except Exception:
            print("Update panel:",panel.inner_text(timeout=5000)[:600])
            raise
        finally:
            browser.close()


if __name__=="__main__":
    if sys.argv[1]=="feed":
        feed()
    else:
        host=subprocess.Popen([sys.executable,"-u",__file__,"feed",sys.argv[1]])
        try:
            for _ in range(100):
                if Path(".ember-upgrades/control/manager.sock").is_socket():
                    break
                time.sleep(.1)
            browser()
        finally:
            host.terminate()
            host.wait(timeout=30)
