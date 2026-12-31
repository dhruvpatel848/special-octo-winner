"""Render a Kubernetes List or prepare the optional Docker Compose HA overlay."""
import argparse
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent


def proxy(compose=False):
    text = (HERE.parents[1] / "frontend/nginx.conf").read_text()
    begin = text.index("  upstream api_server {")
    end = text.index("  server {", begin)
    if text.count("proxy_pass http://api_server;") != 2:
        raise ValueError("Unexpected nginx configuration")
    text = text[:begin] + "  proxy_next_upstream off;\n" + text[end:]
    if compose:
        block = """    resolver 127.0.0.11 ipv6=off valid=3s;
    set $writer backend;
    if (-f /run/leader/standby) { set $writer standby; }
"""
        text = text.replace("    listen 127.", block + "    listen 127.")
        target = "$writer"
    else:
        target = "ember-api"
    return text.replace("http://api_server;", f"http://{target}:8000;")


def resources(namespace, domain, storage, size, api, web, cidrs):
    dns = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not re.fullmatch(dns, namespace) or namespace in {"default","kube-system","kube-public","kube-node-lease"}:
        raise ValueError("Use a dedicated namespace")
    if not all(len(s) <= 253 and all(re.fullmatch(dns, p) for p in s.split(".")) for s in (domain, storage)):
        raise ValueError("Invalid host or storage class")
    if not 1 <= size <= 65536 or not cidrs or any(not ipaddress.ip_network(c).prefixlen for c in cidrs):
        raise ValueError("Require bounded volume size and restricted load balancer networks")
    if api == web or not all(re.fullmatch(r"[a-z0-9][a-z0-9._:/-]+@sha256:[a-f0-9]{64}", s) for s in (api, web)):
        raise ValueError("Specify distinct digest-pinned images")
    items = []

    def add(kind, name, spec, version="v1"):
        items.append(dict(kind=kind, apiVersion=version, metadata=dict(name=name,namespace=namespace),spec=spec))

    def labels(tier):
        return {"app.kubernetes.io/name":"emberwatch", "app.kubernetes.io/component":tier}

    config = proxy()
    config_name = "ember-web-" + sha256(config.encode()).hexdigest()[:12]
    items.append(dict(kind="ConfigMap",apiVersion="v1",metadata=dict(name=config_name,namespace=namespace),
                      immutable=True,data={"nginx.conf":config}))
    add("PersistentVolumeClaim", "ember-data", dict(accessModes=["ReadWriteOncePod"], storageClassName=storage,
        resources=dict(requests={"storage":f"{size}Gi"})))
    for name in ("ember-api","ember-writer"):
        spec = dict(selector=labels("api"),ports=[dict(port=8000,targetPort=8000)])
        if name == "ember-writer":
            spec["clusterIP"] = "None"
        add("Service",name,spec)
    add("Service","ember-web",dict(selector=labels("web"),type="LoadBalancer",
        loadBalancerSourceRanges=cidrs,ports=[dict(name="https",port=443,targetPort=8080)]))
    add("NetworkPolicy", "ember-internal", dict(podSelector=dict(matchLabels=labels("api")),policyTypes=["Ingress"],
        ingress=[{"from":[dict(podSelector=dict(matchLabels=labels("web")))], "ports":[dict(port=8000)]}]),
        "networking.k8s.io/v1")
    origin = "https://" + domain
    for tier in ("api","web"):
        writer = tier == "api"
        uid = 10001 if writer else 101
        volumes = [dict(name="tmp",emptyDir={"sizeLimit":"128Mi"})]
        mounts = [dict(name="tmp",mountPath="/tmp")]
        environment = {"AEGIS_ORIGIN":origin}
        if writer:
            environment.update(AEGIS_ENV="production",CORS_ORIGINS=origin,CYBER_DATA_DIR="/data",
                SANDBOX_RUNTIME="/tmp/runtime",DATA_SOURCE="live",ENABLE_LEGACY_HOST_WRITES="0",
                EMBER_GCP_DISPATCH="off",DEFENCE_SANDBOX="0",GCP_DISCOVERY="0",LLM_MODE="offline")
            volumes.append(dict(name="data",persistentVolumeClaim=dict(claimName="ember-data")))
            mounts.append(dict(name="data",mountPath="/data"))
        else:
            environment["AEGIS_TLS"]="on"
            volumes.extend([dict(name="config",configMap=dict(name=config_name)),
                dict(name="tls",secret=dict(secretName="ember-tls",defaultMode=288,
                     items=[dict(key="tls.crt",path="fullchain.pem"),dict(key="tls.key",path="privkey.pem")] ))])
            mounts.extend([dict(name="config",mountPath="/etc/nginx/nginx.conf",subPath="nginx.conf",readOnly=True),
                           dict(name="tls",mountPath="/run/ember-tls",readOnly=True)])
        env = [dict(name=k,value=v) for k,v in environment.items()]
        if writer:
            env.extend(dict(name=k,valueFrom=dict(secretKeyRef=dict(name="ember-bootstrap",key=k)))
                       for k in ("AEGIS_INTEGRATION_KEY","AEGIS_ADMIN_TOKEN","EMBER_ADMIN_EMAIL"))
        # Kubelet connects to the pod IP. Send the same trusted host as the reverse proxy.
        def probe(path):
            return dict(httpGet=dict(path=path,port=8000,httpHeaders=[dict(name="Host",value="backend")]))

        check = probe("/readyz") if writer else dict(
            exec=dict(command=["wget","-q","-O","/dev/null","http://127.0.0.1:8081/readyz"]))
        alive = probe("/healthz") if writer else dict(tcpSocket=dict(port=8080))
        container = dict(name=tier,image=api if writer else web,env=env,volumeMounts=mounts,
            securityContext=dict(readOnlyRootFilesystem=True,allowPrivilegeEscalation=False,capabilities=dict(drop=["ALL"])),
            resources=dict(requests={"cpu":"500m","memory":"1Gi"} if writer else {"cpu":"100m","memory":"64Mi"},
                           limits={"cpu":"2","memory":"2Gi"} if writer else {"cpu":"500m","memory":"192Mi"}),
            startupProbe=dict(**alive,periodSeconds=5,timeoutSeconds=4,failureThreshold=60),
            readinessProbe=dict(**check,periodSeconds=5,timeoutSeconds=4,failureThreshold=2),
            livenessProbe=dict(**alive,periodSeconds=10,timeoutSeconds=5,failureThreshold=6))
        pods=dict(automountServiceAccountToken=False,terminationGracePeriodSeconds=60,volumes=volumes,
            securityContext=dict(runAsNonRoot=True,runAsUser=uid,runAsGroup=uid,fsGroup=uid,
                                 seccompProfile=dict(type="RuntimeDefault")),containers=[container])
        selector = dict(matchLabels=labels(tier))
        workload=dict(replicas=1 if writer else 2,selector=selector,
                      template=dict(metadata=dict(labels=labels(tier)),spec=pods))
        if writer:
            workload["serviceName"]="ember-writer"
            add("StatefulSet","ember-writer",workload,"apps/v1")
        else:
            pods["affinity"]=dict(podAntiAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=[
                dict(labelSelector=selector,topologyKey="kubernetes.io/hostname")]))
            workload["strategy"]=dict(type="RollingUpdate",rollingUpdate=dict(maxUnavailable=1,maxSurge=0))
            add("Deployment","ember-web",workload,"apps/v1")
            add("PodDisruptionBudget","ember-web",dict(minAvailable=1,selector=selector),"policy/v1")
    return dict(apiVersion="v1",kind="List",items=items)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    commands=parser.add_subparsers(dest="mode",required=True)
    commands.add_parser("compose")
    k=commands.add_parser("cluster")
    for name in ("namespace","domain","storage","api","web"):
        k.add_argument("--"+name,required=True)
    k.add_argument("--size",type=int,required=True)
    k.add_argument("--cidr",dest="cidrs",action="append",required=True)
    params=vars(parser.parse_args())
    if params.pop("mode")=="compose":
        (HERE/"nginx.active.conf").write_text(proxy(True),encoding="utf8",newline="\n")
    else:
        print(json.dumps(resources(**params),indent=2))
