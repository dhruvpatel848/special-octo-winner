"""Project explicit inventory facts into a read-only graph, separate from execution."""
from collections import defaultdict
import json
from urllib.parse import unquote
from hashlib import sha256

from .resource_inventory import aws_key, azure_key, gcp_key
from .connection_http import ConnectionFailure, PermissionDenied


def enrich_iam(request, items, test):
    """Keep only grants on resources returned in this project inventory."""
    by_name = {item["name"]: item for item in items}
    params = {"pageSize":1 if test else 100}
    for _ in range(60):
        try:
            page = request("GET",":searchAllIamPolicies",params=params)
        except PermissionDenied:
            for row in items:
                row.pop("_bindings",None)
                row["_iam_missing"] = True
            return
        for entry in page.get("results",[]):
            row = by_name.get(entry["resource"])
            if row is not None:
                row.setdefault("_bindings",[]).extend(entry["policy"].get("bindings",[]))
        if test or not page.get("nextPageToken"):
            return
        params["pageToken"] = page["nextPageToken"]
    raise ConnectionFailure("Cloud IAM search exceeds 60 pages. Narrow the project scope.")


def many(value):
    return value if isinstance(value,list) else [value] if value else []


def facts(source, row):
    aliases, links, exposure, grants = [], [], [], []
    def link(key, relation, detail="", reverse=False):
        if key:
            links.append([key, relation, detail, reverse])

    if source.provider=="aws_assets":
        account, region = row["accountId"], row["awsRegion"]
        config = row.get("configuration") or {}
        if isinstance(config,str):
            config = json.loads(config)
        def ref(kind, rid):
            if kind and rid:
                return f"config:{account}:{region}:{kind}:{rid}"
        if row.get("resourceId"):
            aliases.append(ref(row["resourceType"],row["resourceId"]))
        for rel in row.get("relationships") or []:
            link(ref(rel.get("resourceType"),rel.get("resourceId")), "associated_with", rel.get("name",""))
        for sg in (config.get("securityGroups") or config.get("vpcSecurityGroups") or []):
            rid = sg if isinstance(sg,str) else sg.get("vpcSecurityGroupId") or sg.get("groupId")
            link(ref("AWS::EC2::SecurityGroup",rid),"protected_by","Security group attachment")
        if config.get("scheme")=="internet-facing":
            exposure.append("Internet-facing load balancer")
        if config.get("publiclyAccessible") is True:
            exposure.append("Public accessibility enabled")
        for rule in config.get("ipPermissions") or []:
            ranges = [*many(rule.get("ipRanges")), *many(rule.get("ipv6Ranges")), *many(rule.get("ipv4Ranges"))]
            if any((r if isinstance(r,str) else r.get("cidrIp") or r.get("cidrIpv6")) in ("0.0.0.0/0","::/0") for r in ranges):
                exposure.append(f"World ingress · {rule.get('ipProtocol','all')} · {rule.get('fromPort','all')}–{rule.get('toPort','all')}")
        for policy in config.get("attachedManagedPolicies") or []:
            arn = policy.get("policyArn")
            if arn:
                grants.append("Attached policy · "+arn)
                link(aws_key(account,arn),"assigned_policy",arn)
        documents = [p.get("policyDocument") for field in ("rolePolicyList","userPolicyList","groupPolicyList") for p in config.get(field) or []]
        documents += [v.get("document") for v in config.get("policyVersionList") or [] if v.get("isDefaultVersion")]
        for doc in documents:
            if isinstance(doc,str):
                doc = json.loads(doc if doc.lstrip().startswith("{") else unquote(doc))
            for stmt in many((doc or {}).get("Statement")):
                if stmt.get("Effect")!="Allow" or not stmt.get("Action"):
                    continue
                label = "Allow · "+", ".join(many(stmt["Action"]))+(" · conditional" if stmt.get("Condition") else "")
                for arn in many(stmt.get("Resource")):
                    grants.append(label+" · "+arn)
                    link(aws_key(account,arn),"policy_allows",label)

    elif source.provider=="azure_assets":
        props = row.get("properties") or {}
        scope = source.url.rsplit("/",1)[1].lower()
        def arm(rid):
            if rid and rid.lower().startswith("/subscriptions/"+scope+"/"):
                return azure_key(rid)
        def principal(uid):
            if uid:
                return "azure-principal:"+scope+":"+uid.lower()
        kind = row["type"].lower()
        if kind=="microsoft.managedidentity/userassignedidentities" and props.get("principalId"):
            aliases.append(principal(props["principalId"]))
        if kind=="microsoft.authorization/roleassignments":
            role = (props.get("roleDefinitionId") or "").rsplit("/",1)[-1]
            if role and props.get("scope"):
                detail = role+(" · conditional" if props.get("condition") else "")
                grants.append(f"{props.get('principalId','Unknown principal')} · {detail} · {props['scope']}")
                link(principal(props.get("principalId")),"assigned_role",detail,True)
                link(arm(props["scope"]),"role_scope",detail)
        for identity in (row.get("identity") or {}).get("userAssignedIdentities") or {}:
            link(arm(identity),"uses_identity")
        link(arm((props.get("networkSecurityGroup") or {}).get("id")),"protected_by")
        for frontend in props.get("frontendIPConfigurations") or []:
            if (frontend.get("properties") or {}).get("publicIPAddress"):
                exposure.append("Public IP on frontend")
        if props.get("allowBlobPublicAccess") is True:
            exposure.append("Blob public access permitted by account")
        for item in props.get("securityRules") or []:
            rule = item.get("properties") or {}
            if rule.get("direction")=="Inbound" and rule.get("access")=="Allow" and any(
                    r in ("Internet","*","0.0.0.0/0","::/0") for r in many(rule.get("sourceAddressPrefix"))+many(rule.get("sourceAddressPrefixes"))):
                ports = rule.get("destinationPortRange") or ", ".join(rule.get("destinationPortRanges") or [])
                exposure.append(f"Internet allow rule · {item.get('name','')} · {rule.get('protocol','')} {ports}")
    else:
        project = source.url.rsplit("/",1)[1]
        versions = row.get("versionedResources") or []
        config = next((v["resource"] for v in versions if v.get("version")=="v1"), (versions or [{}])[0].get("resource",{}))
        def member(email):
            return f"service-account:{project}:{email}"
        if row["assetType"]=="iam.googleapis.com/ServiceAccount" and config.get("email"):
            aliases.append(member(config["email"]))
        if row.get("_iam_missing"):
            grants.append("IAM visibility unavailable · check cloudasset.assets.searchAllIamPolicies")
        for binding in row.get("_bindings",[]):
            detail = binding["role"]+(" · conditional" if binding.get("condition") else "")
            for actor in binding.get("members",[]):
                grants.append(actor+" · "+detail)
                if actor.startswith("serviceAccount:"):
                    link(member(actor.split(":",1)[1]),"granted_role",detail,True)
                elif actor in ("allUsers","allAuthenticatedUsers"):
                    exposure.append(actor+" · "+detail)
        for key in ("backendService","target","defaultService","urlMap"):
            uri = config.get(key,"")
            if uri:
                name = uri.replace("https://www.googleapis.com/compute/v1/","//compute.googleapis.com/").replace(
                    "https://compute.googleapis.com/compute/v1/","//compute.googleapis.com/")
                link(gcp_key(project,name,row.get("project")),"routes_to",key)
        if config.get("loadBalancingScheme") in ("EXTERNAL","EXTERNAL_MANAGED") and row["assetType"].endswith("/ForwardingRule"):
            exposure.append("External forwarding rule")
        if (config.get("direction","INGRESS")=="INGRESS" and not config.get("disabled") and
                set(config.get("sourceRanges") or []) & {"0.0.0.0/0","::/0"}):
            for rule in config.get("allowed") or []:
                exposure.append("World ingress · "+rule["IPProtocol"]+" · "+", ".join(rule.get("ports") or ["all ports"]))
    return {"aliases":aliases, "links":links, "exposure":sorted(set(exposure)), "grants":sorted(set(grants)),
            "iam_missing":bool(row.get("_iam_missing"))}


def project(nodes):
    """Resolve only unique, fully scoped references in the latest successful snapshots."""
    index = defaultdict(set)
    observed = {}
    for node in nodes:
        sw = node.get("software") or {}
        fact = sw.pop("cloud_facts",None)
        if not fact:
            continue
        observed[node["id"]] = fact
        for key in sw.get("cloud_keys",[]) + fact["aliases"]:
            index[key].add(node["id"])
        node["cloud"] = {"iam_missing":fact.get("iam_missing",False),"grants":fact["grants"],"exposure":fact["exposure"],"unresolved":0,
                         "observed":node.get("last_seen"),"source":(node.get("discovery_sources") or [""])[0]}
    edges, outgoing = {}, defaultdict(list)
    for node in nodes:
        aid = node["id"]
        for key, relation, detail, reverse in observed.get(aid,{}).get("links",[]):
            if len(index[key])!=1:
                node["cloud"]["unresolved"] += 1
                continue
            other = next(iter(index[key]))
            if other==aid:
                continue
            u,v = (other,aid) if reverse else (aid,other)
            eid = "cloud-"+sha256(json.dumps([u,v,relation,detail]).encode()).hexdigest()
            if eid in edges:
                continue
            edges[eid] = dict(id=eid,source=u,target=v,relation=relation,detail=detail,
                              discovered=True,cloud=True,criticality=None)
            if relation=="protected_by":
                outgoing[v].append((u,"applies to"))
            elif relation!="associated_with":
                outgoing[u].append((v,relation.replace("_"," ")))
    # Short evidence trails only. These are never passed to remediation or recovery.
    trails = []
    for start, fact in observed.items():
        if not fact["exposure"]:
            continue
        queue = [([start],[])]
        count = 0
        while queue and count<20:
            ids, steps = queue.pop()
            choices = [(n,label) for n,label in outgoing[ids[-1]] if n not in ids] if len(ids)<4 else []
            if choices:
                queue.extend((ids+[n],steps+[label]) for n,label in choices[:20])
            elif steps:
                trails.append(dict(nodes=ids,steps=steps))
                count += 1
    return list(edges.values()), trails
