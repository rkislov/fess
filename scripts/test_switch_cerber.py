import importlib.util
from datetime import datetime, timezone, timedelta
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("switch", Path(__file__).with_name("switch-cerber.py"))
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


@patch.object(deploy.time, "sleep")
class TestReadySwitch(unittest.TestCase):
    args = ("http://127.0.0.1:8000", "db0735be-0ab9-4611-a774-38e35627cd02",
            "http://127.0.0.1:9001", "http://127.0.0.1:9002", "0"*64, "local")
    now = datetime.now(timezone.utc)
    ok = {"enabled": True, "health": {"at": now.isoformat(), "alerts": []}}

    def test_not_ready(self, sleep):
        for bad in [{}, {"enabled": False}, {"enabled": True, "health": {
                "at": self.now.isoformat(), "alerts": [{"severity": "critical"}]}},
                {"enabled": True, "health": {"at": (self.now-timedelta(minutes=5)).isoformat()}}]:
            with patch.object(deploy, "request", side_effect=[self.ok, bad]) as send:
                with self.assertRaises(ValueError):
                    deploy.switch(*self.args, apply=True)
                self.assertEqual(send.call_count, 2)
                for call in send.call_args_list:
                    self.assertTrue(call.args[0].endswith("/admin/api/event-health"))
                    self.assertNotIn("Authorization", call.args[1])

    def test_switch(self, sleep):
        for apply in (False, True):
            with patch.object(deploy, "request", side_effect=[self.ok]*3+[{"updated": True}]) as send:
                deploy.switch(*self.args, apply=apply)
                self.assertEqual(send.call_count, 3+int(apply))
                if apply:
                    url, headers, data = send.call_args.args
                    self.assertTrue(url.endswith("/switch"))
                    self.assertNotIn("Cookie", headers)
                    self.assertEqual(data["expected_base_url"], self.args[2])

    def test_origins(self, sleep):
        for origin in ("http://remote.test", "https://x@remote.test", "ftp://example.com", "https://a/b"):
            with self.assertRaises(ValueError):
                deploy.origin(origin)


if __name__ == "__main__":
    unittest.main()
