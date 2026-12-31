"""Local-only HTTPS service for the browser flow. Reuses the test mailbox certificate."""
import json
import ssl
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from app import connection_http


def start(directory, credential):
    from oidc_receiver import Issuer
    issuer = Issuer(directory, credential)
    bucket = "arn:aws:s3:::logs-bucket"
    sql = "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/infra/providers/Microsoft.Sql/servers/main/databases/orders-db"
    firewall = "//compute.googleapis.com/projects/project-test/global/firewalls/edge-rule"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, scheme, body):
            if scheme and self.headers.get("Authorization") != scheme + " " + credential:
                return self.send_error(403)
            self.respond(body)

        def respond(self,body):
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.startswith("/oidc/"):
                return issuer.respond(self)
            path=urlsplit(self.path).path
            if path.endswith("/Microsoft.Security/alerts"):
                vm=path.split("/providers/")[0]+"/resourceGroups/infra/providers/Microsoft.Compute/virtualMachines/az-test"
                return self.reply("Bearer",{"value":[{"id":path+"/test","properties":{
                    "alertDisplayName":"Azure exposure","severity":"High","timeGeneratedUtc":"2026-01-01T12:00:00Z",
                    "resourceIdentifiers":[{"type":"AzureResource","azureResourceId":vm},{"type":"AzureResource","azureResourceId":sql.upper()}]}}]})
            if path=="/v1/projects/project-test:searchAllIamPolicies":
                return self.reply("Bearer",{"results":[{"resource":"//storage.googleapis.com/cloud-logs-test","policy":{"bindings":[
                    {"role":"roles/storage.objectViewer","members":["serviceAccount:viewer@project-test.iam.gserviceaccount.com"]}]}}]})
            if path=="/v1/projects/project-test:searchAllResources":
                assert "compute.googleapis.com/Firewall" in parse_qs(urlsplit(self.path).query)["assetTypes"]
                return self.reply("Bearer",{"results":[{"assetType":"compute.googleapis.com/Firewall","name":firewall,
                    "versionedResources":[{"version":"v1","resource":{"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["443"]}]}}]},
                    {"assetType":"storage.googleapis.com/Bucket","name":"//storage.googleapis.com/cloud-logs-test"},
                    {"assetType":"iam.googleapis.com/ServiceAccount","name":"//iam.googleapis.com/projects/project-test/serviceAccounts/123",
                    "displayName":"inventory-viewer","versionedResources":[{"version":"v1","resource":{"email":"viewer@project-test.iam.gserviceaccount.com"}}]}]})
            if path.endswith("/locations/global/findings"):
                return self.reply("Bearer",{"listFindingsResults":[{"finding":{
                    "name":"projects/123/sources/1/locations/global/findings/one","category":"SCC exposure",
                    "severity":"HIGH","eventTime":"2026-01-01T12:00:00Z","state":"ACTIVE",
                    "resourceName":"//compute.googleapis.com/projects/project-test/zones/test/instances/111"}},
                    {"finding":{"name":"projects/123/sources/1/locations/global/findings/two","category":"Firewall exposure",
                    "severity":"HIGH","eventTime":"2026-01-01T12:00:00Z","state":"ACTIVE","resourceName":firewall}}]})
            if path.endswith("/Microsoft.Compute/virtualMachines"):
                return self.reply("Bearer", {"value":[{"name":"az-test","id":path.split("/providers/")[0]+"/resourceGroups/infra/providers/Microsoft.Compute/virtualMachines/az-test","location":"eastus","properties":{}}]})
            if path.endswith("/Microsoft.SecurityInsights/incidents"):
                return self.reply("Bearer", {"value":[{"name":"alert-test","properties":{"severity":"High","title":"Incident"}}]})
            if path.endswith("/aggregated/instances"):
                return self.reply("Bearer", {"items":{"zones/test":{"instances":[{"name":"gce-test","id":"111","machineType":"small"}]}}})
            if urlsplit(self.path).path == "/services/alerts/fired_alerts/-":
                return self.reply("Bearer", {"paging":{"total":1},"entry":[{"name":"Access review",
                    "content":{"sid":"sid-1","severity":5,"trigger_time":datetime.now(timezone.utc).timestamp()}}]})
            if self.path=="/inventory":
                return self.reply("Bearer",{"result":[{"sys_id":"ci-2","name":"managed.internal"}]})
            if urlsplit(self.path).path != "/api/now/table/cmdb_ci":
                return self.send_error(404)
            self.reply("Bearer", {"result":[{"sys_id":"ci-1","name":"billing.internal"}]})

        def do_POST(self):
            if self.path.startswith("/oidc/"):
                return issuer.respond(self)
            if self.headers.get("X-Amz-Target")=="Logs_20140328.FilterLogEvents":
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert query["logGroupName"]=="/aws/flow" and "/logs/aws4_request" in self.headers["Authorization"]
                return self.respond({"events":[{"message":"2 123456789012 eni-1 10.1.1.1 10.1.1.2 111 443 6 1 90 1 2 ACCEPT OK"}]})
            if self.path=="/v2/entries:list":
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert query["resourceNames"]==["projects/project-test"]
                return self.reply("Bearer",{"entries":[{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","status":{"code":7}}}]})
            if self.path.startswith("/v1/workspaces/") and self.path.endswith("/query"):
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert "AZFWNetworkRule" in query["query"]
                return self.reply("Bearer",{"tables":[{"rows":[["network_denied",7],["iam_success",2]]}]})
            if self.path=="/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01":
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert query["subscriptions"]==[sql.split("/")[2]] and "microsoft.sql/servers/databases" in query["query"]
                return self.reply("Bearer",{"data":[{"name":"orders-db","type":"Microsoft.Sql/servers/databases","id":sql},
                    {"name":"orders-reader","id":sql+"/providers/Microsoft.Authorization/roleAssignments/123",
                     "type":"Microsoft.Authorization/roleAssignments","properties":{"scope":sql,"principalId":"abc","roleDefinitionId":"roles/sql-reader"}}]})
            if self.path=="/" and self.headers.get("X-Amz-Target")=="StarlingDoveService.SelectResourceConfig":
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert "AWS::S3::Bucket" in query["Expression"] and "/us-east-1/config/aws4_request" in self.headers["Authorization"]
                return self.respond({"Results":[json.dumps({"accountId":"123456789012","resourceType":"AWS::S3::Bucket",
                    "resourceId":"logs-bucket","arn":bucket,"awsRegion":"us-east-1"}),
                    json.dumps({"accountId":"123456789012","resourceType":"AWS::EC2::SecurityGroup","awsRegion":"us-east-1",
                       "resourceId":"sg-web","arn":"arn:aws:ec2:us-east-1:123456789012:security-group/sg-web",
                       "configuration":{"ipPermissions":[{"ipProtocol":"tcp","fromPort":443,"toPort":443,"ipRanges":["0.0.0.0/0"]}]}}),
                    json.dumps({"accountId":"123456789012","resourceType":"AWS::ElasticLoadBalancingV2::LoadBalancer","awsRegion":"us-east-1",
                       "resourceId":"front-end","arn":"arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/front-end/123",
                       "configuration":{"securityGroups":["sg-web"]}})]})
            if self.path.endswith("/token"):
                fields=parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                if fields.get("client_secret")!=[credential] and not fields.get("assertion"):
                    return self.send_error(403)
                return self.respond({"access_token":credential,"expires_in":3600,"token_type":"Bearer"})
            if self.path.endswith(("/findings","/findings/get")):
                query=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if not self.headers.get("Authorization","").startswith("AWS4-HMAC-SHA256 "):
                    return self.send_error(403)
                if self.path=="/findings":
                    return self.respond({"Findings":[{"Id":"finding-1","ProductArn":"arn:aws:securityhub:us-east-1:123456789012:product/test",
                        "Title":"Hub exposure","Severity":{"Label":"HIGH"},"AwsAccountId":"123456789012",
                        "UpdatedAt":"2026-01-01T12:00:00Z","Resources":[{"Type":"AwsEc2Instance",
                        "Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"},{"Type":"AwsS3Bucket","Id":bucket}]}]})
                if self.path.endswith("/get"):
                    if query["findingIds"]!=["finding-2"]:
                        return self.send_error(400)
                    return self.respond({"findings":[{"id":"finding-2","accountId":"123456789012","region":"us-east-1",
                        "title":"GuardDuty exposure","type":"Policy","updatedAt":"2026-01-01T12:00:00Z",
                        "severity":8,"resource":{"s3BucketDetails":[{"arn":bucket}],"instanceDetails":{"instanceId":"i-0123456789abcdef0"}}}]})
                return self.respond({"findingIds":["finding-2"]})
            if self.path == "/":
                fields=parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
                if fields.get("Action")!=["DescribeInstances"] or not self.headers.get("Authorization","").startswith("AWS4-HMAC-SHA256 "):
                    return self.send_error(403)
                return self.respond("<DescribeInstancesResponse><requestId>req</requestId><reservationSet><item>"
                                    "<ownerId>123456789012</ownerId><instancesSet><item><privateDnsName>aws-test</privateDnsName><instanceId>i-0123456789abcdef0</instanceId></item></instancesSet>"
                                    "</item></reservationSet></DescribeInstancesResponse>")
            if self.path == "/alerts/combined/alerts/v1":
                self.rfile.read(int(self.headers["Content-Length"]))
                return self.reply("Bearer",{"resources":[{"id":"incident","name":"Falcon alert","severity":85}]})
            if self.path == "/wazuh-alerts-*/_search":
                self.rfile.read(int(self.headers["Content-Length"]))
                return self.reply("Bearer",{"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_source":{
                    "id":"event-54","timestamp":datetime.now(timezone.utc).isoformat(),
                    "rule":{"level":10,"id":"820","description":"Access review"}}}]}})
            if self.path != "/.alerts-security.alerts-default/_search":
                return self.send_error(404)
            query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if "range" not in query["query"]:
                return self.send_error(400)
            self.reply("ApiKey", {"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"fields":{
                "kibana.alert.uuid":["alert-1"],"kibana.alert.rule.name":["Policy review"],
                "kibana.alert.severity":["high"],"host.name":["billing.internal"],
                "@timestamp":[datetime.now(timezone.utc).isoformat()]}}]}})

    receiver = ThreadingHTTPServer(("127.0.0.1",0),Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(directory/"test.pem", directory/"test.key")
    receiver.socket = tls.wrap_socket(receiver.socket, server_side=True)
    threading.Thread(target=receiver.serve_forever,daemon=True).start()

    def local(host,port):
        if (host,port) != receiver.server_address:
            raise AssertionError("Unexpected external destination")
        return host

    # Route fixed cloud origins into this isolated TLS fixture process only.
    exchange=connection_http.exchange
    def redirect(url,method,headers,data,timeout):
        target=urlsplit(url)
        if target.hostname=="127.0.0.1":
            return exchange(url,method,headers,data,timeout)
        assert target.hostname in {"logs.us-east-1.amazonaws.com","api.loganalytics.azure.com","logging.googleapis.com","config.us-east-1.amazonaws.com","cloudasset.googleapis.com","login.microsoftonline.com","management.azure.com","oauth2.googleapis.com",
                                   "securityhub.us-east-1.amazonaws.com","guardduty.us-east-1.amazonaws.com",
                                   "securitycenter.googleapis.com","compute.googleapis.com","api.crowdstrike.com","ec2.us-east-1.amazonaws.com"}
        result=exchange(target._replace(netloc="127.0.0.1:"+str(receiver.server_port)).geturl(),
                        method,headers,data,timeout)
        return result.encode() if target.hostname.startswith("ec2.") else result

    connection_http.exchange = redirect
    connection_http.resolve = local
    (directory/"api-port").write_text(str(receiver.server_port))
    return receiver
