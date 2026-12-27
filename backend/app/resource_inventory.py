"""Read-only non-compute inventory queries and provider-scoped resource identities."""
import json
import re
from hashlib import sha256

from .connection_http import ConnectionFailure

PROVIDERS = [
    dict(id="aws_assets", category="Cloud", label="AWS Config", auth=["AWS Signature V4"],
         hint="Buckets, databases, IAM, network controls and load balancers recorded in this region. Grant config:SelectResourceConfig."),
    dict(id="azure_assets", category="Cloud", label="Azure Resource Graph", auth=["Microsoft OAuth","Bearer"],
         hint="Storage, databases, identities, role assignments, firewalls and load balancers. Grant Reader on the subscription."),
    dict(id="gcp_assets", category="Cloud", label="Google Cloud Asset Inventory", auth=["Service account","Bearer"],
         hint="Buckets, databases, IAM, firewall rules and balancing resources. Enable Cloud Asset API and grant cloudasset.assets.searchAllResources and cloudasset.assets.searchAllIamPolicies for grants."),
]
KINDS = {p["id"]: "Generic" for p in PROVIDERS}

AWS = {
    "AWS::S3::Bucket":"S3 bucket", "AWS::RDS::DBInstance":"RDS database",
    "AWS::RDS::DBCluster":"RDS cluster", "AWS::DynamoDB::Table":"DynamoDB table",
    "AWS::IAM::User":"IAM user", "AWS::IAM::Role":"IAM role", "AWS::IAM::Policy":"IAM policy",
    "AWS::IAM::Group":"IAM group", "AWS::EC2::SecurityGroup":"Security group",
    "AWS::NetworkFirewall::Firewall":"Network Firewall",
    "AWS::ElasticLoadBalancingV2::LoadBalancer":"Load balancer",
    "AWS::ElasticLoadBalancing::LoadBalancer":"Classic load balancer",
}
AZURE = {
    "microsoft.storage/storageaccounts":"Storage account",
    "microsoft.storage/storageaccounts/blobservices/containers":"Blob container",
    "microsoft.sql/servers/databases":"SQL database", "microsoft.documentdb/databaseaccounts":"Cosmos DB account",
    "microsoft.dbforpostgresql/flexibleservers":"PostgreSQL server", "microsoft.dbformysql/flexibleservers":"MySQL server",
    "microsoft.managedidentity/userassignedidentities":"IAM managed identity",
    "microsoft.authorization/roleassignments":"IAM role assignment",
    "microsoft.network/networksecuritygroups":"Network security group",
    "microsoft.network/azurefirewalls":"Azure Firewall", "microsoft.network/loadbalancers":"Load balancer",
    "microsoft.network/applicationgateways":"Application gateway",
}
GCP = {
    "storage.googleapis.com/Bucket":"Storage bucket", "sqladmin.googleapis.com/Instance":"Cloud SQL instance",
    "firestore.googleapis.com/Database":"Firestore database", "iam.googleapis.com/ServiceAccount":"IAM service account",
    "iam.googleapis.com/Role":"IAM role", "compute.googleapis.com/Firewall":"Firewall rule",
    "compute.googleapis.com/ForwardingRule":"Load balancer forwarding rule",
    "compute.googleapis.com/BackendService":"Backend service",
    "compute.googleapis.com/TargetHttpProxy":"HTTP proxy",
    "compute.googleapis.com/TargetHttpsProxy":"HTTPS proxy",
    "compute.googleapis.com/UrlMap":"URL map",
}


def page(provider, request, size, cursor):
    if provider == "aws_assets":
        types = ", ".join(map(repr, AWS))
        query = {"Expression":"SELECT accountId, awsRegion, resourceType, resourceId, resourceName, arn, configuration, relationships "
                 f"WHERE resourceType IN ({types})", "Limit":min(size,100)}
        if cursor:
            query["NextToken"] = cursor
        data = request("POST","/",query)
        rows, token = [json.loads(row) for row in data["Results"]], data.get("NextToken")
    elif provider == "azure_assets":
        types = ", ".join(map(repr, AZURE))
        query = (f"Resources | where type in~ ({types}) | project id, name, type, location, properties, identity "
                 "| union (AuthorizationResources | where type =~ 'microsoft.authorization/roleassignments' "
                 "| project id, name, type, location='global', properties, identity=dynamic(null)) | order by id asc")
        options = {"$top":size, "resultFormat":"objectArray"}
        if cursor:
            options["$skipToken"] = cursor
        data = request("POST","/providers/Microsoft.ResourceGraph/resources",
                       params={"api-version":"2022-10-01"}, json={"query":query,"options":options})
        rows, token = data["data"], data.get("$skipToken")
        if not token and str(data.get("resultTruncated")).lower()=="true":
            raise ConnectionFailure("Azure returned a partial inventory without a continuation token.")
    else:
        params = {"assetTypes":list(GCP), "pageSize":size,
                  "readMask":"name,assetType,displayName,location,project,versionedResources"}
        if cursor:
            params["pageToken"] = cursor
        data = request("GET",":searchAllResources",params=params)
        rows, token = data.get("results",[]), data.get("nextPageToken")
    return rows, bool(token), token


def aws_key(account, arn):
    parts = arn.split(":",5)
    if (len(parts)==6 and parts[:2]==["arn","aws"] and parts[5] and
            re.fullmatch(r"\d{12}",account) and (parts[4]==account or
            (parts[2]=="s3" and not parts[4]))):
        return f"aws:{account}:{arn}"


def azure_key(resource):
    if isinstance(resource,str) and re.fullmatch(
            r"/subscriptions/[^/]+/(?:resourceGroups/[^/]+/)?providers/[^/]+/(?:[^/]+/[^/]+)(?:/[^/]+/[^/]+)*",resource,re.I):
        return "azure:"+resource.lower()


def gcp_key(project, name, project_ref):
    if not name.startswith("//") or "/" not in name[2:]:
        return None
    host, path = name[2:].split("/",1)
    if host not in {t.split("/")[0] for t in GCP}:
        return None
    if path.startswith("projects/"):
        owner, _, suffix = path.removeprefix("projects/").partition("/")
        if not owner or not suffix:
            return None
        if owner != project and not (owner.isdigit() and project_ref=="projects/"+owner):
            return None
        path = "projects/"+project+"/"+suffix
    return f"gcp:{project}://{host}/{path}"


def normalize(source, row):
    scope = source.url.rsplit("/",1)[1]
    if source.provider=="aws_assets":
        vendor, kind = "AWS", AWS[row["resourceType"]]
        key = aws_key(row["accountId"], row["arn"])
        name, location = row.get("resourceName") or row["resourceId"], row["awsRegion"]
    elif source.provider=="azure_assets":
        vendor, kind = "Microsoft Azure", AZURE[row["type"].lower()]
        key = azure_key(row["id"]) if row["id"].lower().startswith("/subscriptions/"+scope.lower()+"/") else None
        name, location = row["name"], row.get("location")
    else:
        vendor, kind = "Google Cloud", GCP[row["assetType"]]
        key = gcp_key(scope,row["name"],row.get("project"))
        name, location = row.get("displayName") or row["name"].rsplit("/",1)[1], row.get("location")
    if not key:
        raise ConnectionFailure("Inventory returned an invalid or out-of-scope resource identifier.")
    return dict(external_id=sha256(key.encode()).hexdigest(), hostname=name[:255],
                category="identity" if kind.startswith("IAM") else "cloud", asset_type=kind,
                vendor=vendor, zone=location or "global", _cloud_keys=[key])
