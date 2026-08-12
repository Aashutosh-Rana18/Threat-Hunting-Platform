import unittest
from syslog_collector import parse
from linux_agent import linux_event


class ParserTests(unittest.TestCase):
    def test_ios(self):
        row = parse("Dec 22 10:02:11 router %SEC-6-IPACCESSLOGP: list 101 permitted tcp 192.0.2.1(9000) -> 203.0.113.5(443), 1 packet", "router")
        self.assertEqual((row["destination_port"], row["protocol"]), (443, "tcp"))

    def test_fortigate(self):
        row = parse('devname="edge" type="traffic" srcip=10.1.2.3 srcport=15 dstip=203.0.113.9 dstport=44444 action="accept" sentbyte=44', "edge")
        self.assertEqual((row["host_name"], row["bytes_sent"], row["destination_port"]), ("edge", 44, 44444))

    def test_iptables(self):
        self.assertEqual(parse("kernel: IN=eth0 SRC=192.0.2.1 DST=192.0.2.4 PROTO=TCP SPT=51 DPT=53", "router")["destination_port"], 53)

    def test_linux(self):
        self.assertEqual(linux_event("sudo: alice : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/id", "h")["event_action"], "sudo_root")
        self.assertEqual(linux_event("crontab[55]: (alice) REPLACE (alice)", "h")["event_action"], "task_created")
        self.assertIsNone(linux_event("sudo: root : TTY=pts/1 ; USER=root ; COMMAND=/usr/bin/id", "h"))
