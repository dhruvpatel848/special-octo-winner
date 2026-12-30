import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import upgrade as u


class ReleaseTests(unittest.TestCase):
    def test_channels_require_published_archive_and_digest(self):
        data = [dict(draft=False, prerelease=i==2, published_at=str(i), id=i, tag_name=f"v{i}",
                     assets=[dict(name=name, state="uploaded", digest="sha256:"+"a"*64)
                             for name in (u.ZIP, u.ZIP+".sha256")]) for i in (2,1)]
        with patch.object(u,"fetch",side_effect=lambda *_:json.dumps(data)):
            self.assertEqual(u.latest(False)["id"],1)
            self.assertEqual(u.latest(True)["id"],2)
            data[0]["assets"].pop()
            with self.assertRaises(RuntimeError):
                u.latest(True)
            data[0]["draft"]=True
            self.assertEqual(u.latest(True)["id"],1)

    def test_reject_modified_artifact_before_extraction(self):
        digest = hashlib.sha256(b"original").hexdigest()
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(u,"fetch",side_effect=[(digest+"  "+u.ZIP).encode(),b"modified"]):
                with self.assertRaisesRegex(RuntimeError,"checksum mismatch"):
                    u.download(dict(tag="v1",sha256=digest),Path(folder))
            self.assertFalse(list(Path(folder).iterdir()))

    def test_timer_scope(self):
        import os
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, XDG_CONFIG_HOME=tmp), \
             patch.object(u, "ROOT", PurePosixPath("/opt/emberwatch")), patch.object(u, "run") as run, \
             patch.object(u, "CURRENT", Path(tmp)/"current.json"):
            u.CURRENT.touch()
            u.schedule(True,False)
            service = next(Path(tmp).rglob("*.service"))
            self.assertIn("scripts/upgrade.py --prerelease",service.read_text())
            self.assertIn("03:00:00",next(Path(tmp).rglob("*.timer")).read_text())
            u.schedule(False,False)
            self.assertNotIn("--prerelease",service.read_text())
            u.schedule(False,True)
            self.assertFalse(service.exists())
            self.assertTrue(all(call.args[:2] == ("systemctl","--user") for call in run.call_args_list))

    def test_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ["../file", ".env", "scripts/../../file", "tls/privkey.pem", "/file"]:
                with ZipFile(root/"candidate.zip","w") as z:
                    z.writestr(name,b"")
                with self.assertRaisesRegex(RuntimeError,"Unexpected archive path"):
                    u.extract(root/"candidate.zip",root/"stage")
            self.assertFalse((root/"stage").exists())


if __name__=="__main__":
    unittest.main()
