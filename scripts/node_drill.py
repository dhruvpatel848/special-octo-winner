"""Disposable Linux CI drill. Never uses a pre-existing cluster or kubeconfig."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import zipfile

from ha.kubernetes import resources

MARKER = """
import os
from app.db import Asset,session_scope
assert os.environ['EMBER_GCP_DISPATCH']=='off'
assert os.environ['ENABLE_LEGACY_HOST_WRITES']=='0'
with session_scope() as db:
    if write:
        db.add(Asset(id=marker,hostname=marker,environment='cloud',asset_type='vm',category='cloud'))
    else:
        assert db.get(Asset,marker).hostname == marker
"""


def drill(root):
    cluster = "ew-" + secrets.token_hex(6)
    config = root / "config"
    env = dict(os.environ, KUBECONFIG=str(config))
    workers = {cluster + "-worker", cluster + "-worker2"}

    def run(*args, stdin=None):
        return subprocess.run(args, env=env, input=stdin, text=True, check=True,
                              stdout=subprocess.PIPE, timeout=300).stdout.strip()

    def k(*args, **kw):
        return run("kubectl", "--context=kind-"+cluster, "-n", cluster, *args, **kw)

    def ready(pod):
        return any(c["type"] == "Ready" and c["status"] == "True"
                   for c in pod["status"].get("conditions", []))

    def check(write):
        k("exec", "ember-writer-0", "--", "python", "-c",
          f"marker={cluster!r}\nwrite={write}\n"+MARKER)

    bundle = root / "bundle"
    with zipfile.ZipFile("release/Emberwatch-observation.zip") as z:
        z.extractall(bundle)
    images = {}
    for tier, context, dockerfile in (("api",bundle,"backend/Dockerfile"),
                                      ("web",bundle/"frontend","Dockerfile")):
        tag = cluster+"-"+tier+":drill"
        run("docker","build","-t",tag,"-f",str(context/dockerfile),str(context))
        images[tier] = tag
    data = root / "disk"
    data.mkdir()
    run("sudo","chown","10001:10001",str(data))
    node = dict(role="worker",extraMounts=[dict(hostPath=str(data),containerPath="/drill")])
    spec = dict(kind="Cluster",apiVersion="kind.x-k8s.io/v1alpha4",
                nodes=[dict(role="control-plane"),node,node])
    try:
        run("kind","create","cluster","--name",cluster,"--config","-","--wait","120s",
            stdin=json.dumps(spec))
        run("kind","load","docker-image",*images.values(),"--name",cluster)
        k("create","namespace",cluster)
        run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
            "-nodes","-subj","/CN=drill.example.org","-keyout",str(root/"key"),"-out",str(root/"crt"))
        k("create","secret","tls","ember-tls","--key",str(root/"key"),"--cert",str(root/"crt"))
        bootstrap = dict(AEGIS_ADMIN_TOKEN=secrets.token_hex(32),EMBER_ADMIN_EMAIL="drill@example.org",
                         AEGIS_INTEGRATION_KEY=base64.urlsafe_b64encode(os.urandom(32)).decode())
        k("create","-f","-",stdin=json.dumps(dict(kind="Secret",apiVersion="v1",
            metadata=dict(name="ember-bootstrap"),stringData=bootstrap)))
        refs = [i+"@"+run("docker","image","inspect","--format","{{.Id}}",i) for i in images.values()]
        manifest = resources(cluster,"drill.example.org","lab",1,*refs,["127.0.0.1/32"])
        manifest["items"] = [o for o in manifest["items"] if o["kind"] != "PersistentVolumeClaim"]
        for obj in manifest["items"]:
            cfg = obj["spec"] if "spec" in obj else {}
            if cfg.get("type") == "LoadBalancer":
                cfg.pop("loadBalancerSourceRanges")
                cfg["type"] = "ClusterIP"
            if "template" in cfg:
                pods = cfg["template"]["spec"]
                c = pods["containers"][0]
                c.update(image=images[c["name"]],imagePullPolicy="Never")
                for volume in pods["volumes"]:
                    if volume.pop("persistentVolumeClaim",None):
                        volume["hostPath"] = dict(path="/drill",type="Directory")
        k("apply","-f","-",stdin=json.dumps(manifest))
        k("rollout","status","statefulset/ember-writer","--timeout=180s")
        k("rollout","status","deployment/ember-web","--timeout=150s")
        old = json.loads(k("get","pod","ember-writer-0","-o","json"))
        lost = old["spec"]["nodeName"]
        assert lost in workers
        info = json.loads(run("docker","inspect",lost))[0]
        assert info["Config"]["Labels"]["io.x-k8s.kind.cluster"] == cluster
        check(True)
        check(False)
        print("Writer and both gateways ready. Committed marker verified on",lost)
        start = time.monotonic()
        run("docker","kill",info["Id"])
        assert run("docker","inspect","--format","{{.State.Running}}",info["Id"]) == "false"
        k("wait","--for=condition=Ready=Unknown","node/"+lost,"--timeout=130s")
        assert run("docker","inspect","--format","{{.State.Running}}",info["Id"]) == "false"
        print("Fenced worker reported Unknown after",round(time.monotonic()-start,2))
        k("taint","node",lost,"node.kubernetes.io/out-of-service=nodeshutdown:NoExecute")
        while time.monotonic()-start < 260:
            items = json.loads(k("get","pods","-o","json"))["items"]
            writers = [p for p in items if p["metadata"]["name"]=="ember-writer-0" and ready(p)]
            gateways = [p for p in items if p["metadata"]["name"].startswith("ember-web-")
                        and ready(p) and p["spec"]["nodeName"] != lost]
            if gateways and writers and writers[0]["metadata"]["uid"] != old["metadata"]["uid"]:
                assert writers[0]["spec"]["nodeName"] in workers-{lost}
                check(False)
                k("exec",gateways[0]["metadata"]["name"],"--","wget","-q","-O","/dev/null",
                  "http://127.0.0.1:8081/readyz")
                print("Replacement ready, marker intact, gateway healthy and dispatch off in seconds",
                      round(time.monotonic()-start,2))
                replacement = writers[0]["metadata"]["uid"]
                run("docker","start",info["Id"])
                k("wait","--for=condition=Ready","node/"+lost,"--timeout=150s")
                k("taint","node",lost,"node.kubernetes.io/out-of-service:NoExecute-")
                k("rollout","status","deployment/ember-web","--timeout=180s")
                pods = json.loads(k("get","pods","-o","json"))["items"]
                assert [p["metadata"]["uid"] for p in pods if ready(p)
                        and p["metadata"]["labels"]["app.kubernetes.io/component"]=="api"] == [replacement]
                assert {p["spec"]["nodeName"] for p in pods if ready(p)
                        and p["metadata"]["labels"]["app.kubernetes.io/component"]=="web"} == workers
                check(False)
                print("Original worker rejoined, two gateways, same replacement writer, marker intact")
                return
            time.sleep(2)
        raise RuntimeError("No healthy replacement")
    except Exception:
        print(k("get","pods","-o","wide"))
        print(k("get","events","--sort-by=.lastTimestamp")[-2500:])
        raise
    finally:
        run("kind","delete","cluster","--name",cluster)
        run("sudo","chown","-R",str(os.getuid()),str(data))


if __name__ == "__main__":
    if not __debug__ or os.getenv("RUNNER_ENVIRONMENT") != "github-hosted":
        raise SystemExit("Use the disposable GitHub hosted workflow")
    with tempfile.TemporaryDirectory() as tmp:
        drill(Path(tmp))
