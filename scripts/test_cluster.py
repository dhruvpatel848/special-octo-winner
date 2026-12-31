"""Validate generated manifests without applying cluster changes."""
import unittest
from ha.kubernetes import resources


class ClusterTests(unittest.TestCase):
    def setUp(self):
        self.params=dict(namespace="security",domain="monitor.example.org",storage="protected",
                         size=50,api="registry/api@sha256:"+"a"*64,web="registry/web@sha256:"+"b"*64,
                         cidrs=["192.0.2.0/24"])

    def test_single_writer(self):
        items={i["kind"]:i for i in resources(**self.params)["items"]}
        self.assertEqual(items["PersistentVolumeClaim"]["spec"]["accessModes"],["ReadWriteOncePod"])
        self.assertEqual(items["StatefulSet"]["spec"]["replicas"],1)
        self.assertEqual(items["Deployment"]["spec"]["replicas"],2)
        for kind in ("StatefulSet","Deployment"):
            spec=items[kind]["spec"]["template"]["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertTrue(spec["securityContext"]["runAsNonRoot"])
            app=spec["containers"][0]
            self.assertIn("readinessProbe",app)
            self.assertIn("livenessProbe",app)
            if kind=="StatefulSet":
                for probe in ("readinessProbe","startupProbe","livenessProbe"):
                    self.assertEqual(app[probe]["httpGet"]["httpHeaders"],[{"name":"Host","value":"backend"}])
                flags={v["name"]:v.get("value") for v in app["env"]}
                self.assertEqual(flags["EMBER_GCP_DISPATCH"],"off")
                self.assertEqual(flags["ENABLE_LEGACY_HOST_WRITES"],"0")
                self.assertEqual(flags["DEFENCE_SANDBOX"],"0")

    def test_reject_public_and_unpinned(self):
        for change in (dict(cidrs=["0.0.0.0/0"]),dict(api="untrusted:latest"),dict(size=0),
                       dict(namespace="kube-system"),dict(domain="a/b")):
            with self.assertRaises(ValueError):
                resources(**{**self.params,**change})


if __name__=="__main__":
    unittest.main()
