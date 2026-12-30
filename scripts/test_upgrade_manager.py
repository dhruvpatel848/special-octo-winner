"""Supervisor tests on Linux. No live provider or Docker calls."""
import datetime as dt
import tempfile
from pathlib import Path
from unittest import TestCase, main
from unittest.mock import patch
from contextlib import ExitStack
import upgrade_manager as m


class ManagerTests(TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.multiple(m.u, STORE=root,CURRENT=root/"current",PENDING=root/"pending"))
        stack.enter_context(patch.object(m,"STATE",root/"state"))
        m.u.write_json(m.u.CURRENT,dict(tag="old",id=1,published="2026",sha256="a"))
        self.candidate=dict(tag="new",id=2,published="2026",sha256="b")
        self.latest=stack.enter_context(patch.object(m.u,"latest",return_value=self.candidate))
        self.install=stack.enter_context(patch.object(m.u,"upgrade"))
        stack.enter_context(patch.object(m.threading.Thread,"start",lambda t:t.run()))
        self.manager=m.Manager()

    def submit(self,action,**kwargs):
        return self.manager.dispatch(dict(actor="admin",action=action,revision=self.manager.view()["revision"],**kwargs))

    def test_daily_schedule_survives_restart_and_fires_once(self):
        self.submit("schedule",enabled=True,hour=2,minute=30,preview=True)
        moment=dt.datetime(2026,1,1,2,30,tzinfo=dt.timezone.utc)
        m.Manager().tick(moment.replace(minute=29))
        self.install.assert_not_called()
        m.Manager().tick(moment)
        m.Manager().tick(moment)
        self.install.assert_called_once_with(self.candidate,reverse=False)
        self.latest.assert_called_once_with(True)
        self.assertEqual(m.Manager().view()["job"]["status"],"succeeded")

    def test_stale_and_replaced_release(self):
        self.assertIn("error",self.submit("check",preview=True,url="https://invalid"))
        self.assertEqual(self.submit("check",preview=True)["available"],"new")
        self.assertIn("error",self.manager.dispatch(dict(actor="admin",action="upgrade",revision=0,target="new")))
        self.assertIn("error",self.submit("upgrade",target="another"))
        self.latest.return_value=dict(self.candidate,sha256="replacement")
        self.assertEqual(self.submit("upgrade",target="new")["job"]["status"],"failed")
        self.install.assert_not_called()

    def test_empty_stable_channel_clears_preview(self):
        state=self.submit("check",preview=True)
        self.assertTrue(state["checked_preview"])
        self.latest.side_effect=m.u.NoRelease()
        empty=self.submit("check",preview=False)
        self.assertIsNone(empty["available"])
        self.assertFalse(empty["checked_preview"])
        self.assertEqual(empty["job"]["status"],"succeeded")
        self.install.assert_not_called()

    def test_rollback_only_recorded_target(self):
        self.submit("schedule",enabled=True,hour=3,minute=5,preview=False)
        self.assertIn("error",self.submit("rollback",target="old"))
        prior=m.current()
        m.u.write_json(m.u.CURRENT,dict(self.candidate,previous=prior))
        result=self.submit("rollback",target="old")
        self.assertFalse(result["schedule"]["enabled"])
        self.install.assert_called_once_with(prior,reverse=True)


if __name__=="__main__":
    main()
