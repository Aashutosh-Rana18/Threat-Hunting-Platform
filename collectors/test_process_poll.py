"""Exercise PID reuse without launching or inspecting a real process."""
import unittest
from unittest.mock import patch
from live_agent import psutil_agent as agent


class TestSampling(unittest.TestCase):
    @patch.object(agent, "build_process_event", side_effect=lambda pid, info: pid)
    def test_creation_and_reuse(self, build):
        previous = {1: {"create_time": 1}, 2: {"create_time": 2}, 4: {"create_time": 4}}
        current = {1: {"create_time": 1}, 2: {"create_time": 3}, 3: {"create_time": 4}}
        self.assertEqual(agent.created_processes(previous, current), [2, 3])
        self.assertEqual(build.call_count, 2)

    @patch.object(agent.psutil, "process_iter")
    def test_existing_process_does_not_require_cmdline_reads(self, processes):
        from unittest.mock import Mock
        proc = Mock(pid=7, info={"pid":7, "create_time":123})
        processes.return_value = [proc]
        prior = {7: {"pid":7, "create_time":123,"name":"example"}}
        self.assertEqual(agent.snapshot_processes(prior), prior)
        proc.as_dict.assert_not_called()


class TestRegistrySnapshot(unittest.TestCase):
    def test_initial_state_and_deletions_are_silent(self):
        monitor = agent.registry_watch
        self.assertEqual(monitor.changes(None, {"old": b"private"}, "lab"), [])
        self.assertEqual(monitor.changes({"old": b"private"}, {}, "lab"), [])

    def test_only_the_changed_name_is_reported(self):
        rows = agent.registry_watch.changes({"keep": b"a", "update": b"b"},
                    {"keep": b"a", "update": b"private", "new": b"other"}, "lab")
        self.assertEqual([r["file_name"] for r in rows], ["update", "new"])
        self.assertNotIn("private", str(rows))
        self.assertEqual(len({r["capture_id"] for r in rows}), 2)
        self.assertTrue(all(r["channel"]=="Windows registry snapshot" for r in rows))
