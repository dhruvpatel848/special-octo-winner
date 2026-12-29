"""In-memory HTTP boundary for Cloud Storage contract tests only."""
import httpx
from urllib.parse import unquote


class StorageAPI:
    def __init__(self):
        self.objects = {}
        self.locked = True
        self.offline = False

    def call(self, method, url, *, accepted=(200,), **kwargs):
        if self.offline:
            raise OSError("offline")
        path = "/storage/v1/b/review-retention"
        if method == "POST":
            assert url.endswith("/upload"+path+"/o")
            assert kwargs["params"]["ifGenerationMatch"] == "0"
            name = kwargs["params"]["name"]
            if name in self.objects:
                return httpx.Response(412)
            self.objects[name] = kwargs["content"]
            return httpx.Response(200)
        assert method == "GET"
        if url.endswith(path):
            return httpx.Response(200, json={"name":"review-retention","projectNumber":"999888",
                "retentionPolicy":{"isLocked":self.locked,"retentionPeriod":"31536000"},
                "iamConfiguration":{"publicAccessPrevention":"enforced"}})
        name = unquote(url.split("/o/")[1])
        if name in self.objects:
            return httpx.Response(200, content=self.objects[name])
        return httpx.Response(404)


CONFIG = dict(bucket="review-retention", days=90, policy_project="policy-control", health_project="health-control")
