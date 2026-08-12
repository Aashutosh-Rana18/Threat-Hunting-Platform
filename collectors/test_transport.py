import os
import tempfile
import unittest
from unittest.mock import patch
import json
from transport import Sender
from windows_firewall import parse
from live_agent.sysmon_agent import parse_record, CHANNELS, SYSMON_CHANNEL


class Tests(unittest.TestCase):
    def test_durability(self):
        with tempfile.TemporaryDirectory(dir=".", prefix="thap-test-") as tmp, patch.dict(os.environ, THAP_INGEST_KEY="test-key",
                THAP_SPOOL=tmp, THAP_API_URL="http://localhost"):
            a = Sender("sysmon", background=False)
            a.save([{"command_line":"private-marker"}], ("security", 34))
            blob = a.db.execute("SELECT payload FROM queue").fetchone()[0]
            self.assertNotIn(b"private-marker", blob)
            cid = json.loads(a.cipher.decrypt(blob))["capture_id"]
            a.db.close()
            b = Sender("sysmon", background=False)
            self.assertEqual(b.offset("security"), 34)
            with patch.object(b, "post", side_effect=[dict(enabled=True),dict(accepted=0),dict(accepted=1)]) as post:
                self.assertFalse(b.flush())
                self.assertTrue(b.flush())
                self.assertEqual(post.call_args.args[1][0]["capture_id"], cid)
                self.assertFalse(b.flush())
            b.db.close()

    def test_heartbeat_cadence_and_background_pause(self):
        with tempfile.TemporaryDirectory(dir=".", prefix="thap-test-") as tmp, patch.dict(
                os.environ, THAP_INGEST_KEY="local-test", THAP_SPOOL=tmp, THAP_API_URL="http://localhost"):
            sender = Sender("process_monitor", background=False)
            try:
                with patch.object(sender, "post", return_value={"enabled": True}) as heartbeat, \
                     patch.object(sender.http, "get") as control, patch("transport.time.monotonic") as clock:
                    clock.return_value = 100
                    sender.flush()
                    clock.return_value = 103
                    control.return_value.status_code = 200
                    control.return_value.json.return_value = {"enabled":False}
                    sender.flush()
                    self.assertFalse(sender.enabled)
                    sender.save([{"event_type":"process"}])
                    self.assertEqual(sender.db.execute("SELECT count(*) FROM queue").fetchone()[0], 0)
                    self.assertEqual(heartbeat.call_count, 1)
                    clock.return_value = 130
                    sender.flush()
                    self.assertEqual(heartbeat.call_count, 2)
                    self.assertTrue(sender.enabled)
            finally:
                sender.db.close()

    def test_records(self):
        for channel, ids in CHANNELS.items():
            for eid in ids:
                xml = f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System><EventID>{eid}</EventID><EventRecordID>91</EventRecordID>
                  <TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><EventData>
                  <Data Name="TargetObject">HKU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Demo</Data>
                  <Data Name="TargetSid">S-1-5-32-544</Data><Data Name="Image">app.exe</Data>
                  <Data Name="DestinationIp">192.0.2.1</Data><Data Name="QueryName">demo.test</Data>
                  <Data Name="LogonType">10</Data><Data Name="TargetFilename">sample.txt</Data></EventData></Event>"""
                rec, data = parse_record(xml, channel)
                self.assertEqual(data["original_timestamp"], "2026-01-01T00:00:00Z")
                self.assertEqual(data["source_event_id"], f"{eid}:{rec}")
                self.assertEqual(data["channel"], channel)
                if eid == 4624:
                    self.assertEqual(data["event_action"], "rdp_logon_success")

    def test_firewall(self):
        row = parse("2026-02-02 04:00:00 DROP TCP 192.0.2.1 192.0.2.2 4000 55",
                    "date time action protocol src-ip dst-ip src-port dst-port".split(), True)
        self.assertEqual(row["destination_port"], 55)
        self.assertEqual(row["original_timestamp"], "2026-02-02T04:00:00+00:00")
