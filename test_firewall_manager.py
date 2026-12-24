import json
import os
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from firewall_manager import FirewallError, FirewallManager, read_connections


class FakeIptables:
    def __init__(self):
        self.chains = {}
        self.hooks = set()

    def __call__(self, command, args=(), timeout=5):
        args = list(args)
        if args[:1] == ["-S"]:
            chain = args[1]
            key = (command, chain)
            if key not in self.chains:
                return subprocess.CompletedProcess(
                    [command, *args], 1, "", "iptables: No chain/target/match by that name."
                )
            lines = [f"-A {chain} {' '.join(rule)}" for rule in self.chains[key]]
            return subprocess.CompletedProcess([command, *args], 0, "\n".join(lines), "")
        if args[:1] == ["-N"]:
            chain = args[1]
            key = (command, chain)
            if key in self.chains:
                return subprocess.CompletedProcess([command, *args], 1, "", "Chain already exists.")
            self.chains[key] = []
            return subprocess.CompletedProcess([command, *args], 0, "", "")
        if args[:1] == ["-C"]:
            hook = (command, args[1], args[3])
            return subprocess.CompletedProcess([command, *args], 0 if hook in self.hooks else 1, "", "")
        if args[:1] == ["-I"]:
            self.hooks.add((command, args[1], args[4]))
            return subprocess.CompletedProcess([command, *args], 0, "", "")
        if args[:1] == ["-A"]:
            self.chains[(command, args[1])].append(args[2:])
            return subprocess.CompletedProcess([command, *args], 0, "", "")
        if args[:1] == ["-D"]:
            chain, *rule = args[1:]
            self.chains[(command, chain)].remove(rule)
            return subprocess.CompletedProcess([command, *args], 0, "", "")
        return subprocess.CompletedProcess([command, *args], 1, "", "unexpected command")


class FirewallManagerTests(unittest.TestCase):
    def setUp(self):
        self.runner = FakeIptables()
        self.manager = FirewallManager(
            runner=self.runner,
            commands={4: "iptables", 6: "ip6tables"},
        )

    def test_blocks_and_unblocks_only_managed_ip_and_port_rules(self):
        blocked_ip = self.manager.block_ip("203.0.113.8", "incoming")
        self.assertFalse(blocked_ip["alreadyBlocked"])
        self.assertEqual(blocked_ip["rules"][0]["address"], "203.0.113.8")
        self.assertTrue(self.manager.block_ip("203.0.113.8", "incoming")["alreadyBlocked"])

        blocked_port = self.manager.block_port("TCP", 443)
        self.assertFalse(blocked_port["alreadyBlocked"])
        self.assertEqual(
            {rule["family"] for rule in blocked_port["rules"] if rule["type"] == "port"},
            {"IPv4", "IPv6"},
        )
        self.assertTrue(self.manager.block_port("tcp", 443)["alreadyBlocked"])
        self.assertTrue(self.manager.block_port("tcp", "443")["alreadyBlocked"])

        self.manager.unblock_ip("203.0.113.8", "incoming")
        self.manager.unblock_port("tcp", 443)
        self.assertEqual(self.manager.list_managed_rules(), [])

    def test_supports_ipv6_and_combined_unblock(self):
        self.manager.block_ip("2001:db8::8", "incoming")
        self.manager.block_ip("2001:db8::8", "outgoing")
        removed = self.manager.unblock_ip("2001:db8::8", "both")
        self.assertTrue(removed["removed"])
        self.assertEqual(removed["rules"], [])

    def test_rejects_loopback_invalid_direction_protocol_and_port(self):
        with self.assertRaises(FirewallError):
            self.manager.block_ip("127.0.0.1")
        with self.assertRaises(FirewallError):
            self.manager.block_ip("::ffff:127.0.0.1")
        with self.assertRaises(FirewallError):
            self.manager.block_ip("203.0.113.8", "sideways")
        with self.assertRaises(FirewallError):
            self.manager.block_port("icmp", 80)
        with self.assertRaises(FirewallError):
            self.manager.block_port("tcp", 65536)
        with self.assertRaises(FirewallError):
            self.manager.block_port("tcp", "443;echo")

    def test_rule_responses_do_not_expose_internal_delete_arguments(self):
        rules = self.manager.block_port("udp", 53)["rules"]
        self.assertEqual(rules[0]["protocol"], "udp")
        self.assertNotIn("_spec", rules[0])

    def test_saves_rules_only_through_netfilter_persistent(self):
        calls = []

        def runner(command, args=(), timeout=5):
            calls.append((command, list(args), timeout))
            if command == "systemctl":
                return subprocess.CompletedProcess(
                    [command, *args], 0, "   Active: active (exited)\n", ""
                )
            return subprocess.CompletedProcess([command, *args], 0, "", "")

        manager = FirewallManager(runner=runner)
        with patch("firewall_manager.shutil.which", return_value="/usr/sbin/netfilter-persistent"):
            result = manager.save_rules()

        self.assertTrue(result["saved"])
        self.assertEqual(
            calls,
            [
                ("netfilter-persistent", ["save"], 30),
                ("systemctl", ["status", "netfilter-persistent"], 15),
            ],
        )
        self.assertEqual(result["serviceStatus"], {"available": True, "status": "active (exited)"})

    def test_reports_persistence_service_status_errors_after_successful_save(self):
        def runner(command, args=(), timeout=5):
            if command == "systemctl":
                return subprocess.CompletedProcess(
                    [command, *args], 4, "", "Unit netfilter-persistent.service could not be found."
                )
            return subprocess.CompletedProcess([command, *args], 0, "", "")

        manager = FirewallManager(runner=runner)
        with patch("firewall_manager.shutil.which", return_value="/usr/sbin/netfilter-persistent"):
            result = manager.save_rules()

        self.assertTrue(result["saved"])
        self.assertEqual(
            result["serviceStatus"],
            {
                "available": False,
                "error": "Unit netfilter-persistent.service could not be found.",
            },
        )

    def test_status_never_elevates_rule_reads_and_keeps_actions_available(self):
        calls = []

        def runner(command, args=(), timeout=5):
            calls.append((command, list(args)))
            return subprocess.CompletedProcess([command, *args], 1, "", "Permission denied")

        manager = FirewallManager(runner=runner)
        with patch("firewall_manager.has_net_admin", return_value=False):
            with patch.object(manager, "has_helper", return_value=True):
                result = manager.status()

        self.assertTrue(result["available"])
        self.assertFalse(result["rulesAvailable"])
        self.assertIsNone(result["enabled"])
        self.assertIsNone(result["rulesCount"])
        self.assertTrue(result["actionsAvailable"])
        self.assertIsNone(result["error"])
        self.assertIn("Permission denied", result["notice"])
        self.assertEqual(calls, [("iptables", ["-S", "SENTINELA_INPUT"])])

    def test_write_helper_still_requires_admin_authentication(self):
        policy_path = Path(__file__).with_name("com.sentinelaai.firewall.policy")
        policy = ET.parse(policy_path).getroot()
        actions = {action.attrib["id"]: action for action in policy.findall("action")}

        self.assertEqual(set(actions), {"com.sentinelaai.firewall"})
        defaults = actions["com.sentinelaai.firewall"].find("defaults")
        self.assertEqual(
            {item.tag: item.text for item in defaults},
            {"allow_any": "no", "allow_inactive": "auth_admin", "allow_active": "auth_admin"},
        )

    def test_firewall_mutation_uses_pkexec_when_direct_privileges_are_unavailable(self):
        calls = []

        def runner(command, args=(), timeout=5):
            calls.append((command, list(args)))
            return subprocess.CompletedProcess(
                [command, *args], 0, json.dumps({"changed": True}), ""
            )

        with tempfile.NamedTemporaryFile() as helper:
            manager = FirewallManager(runner=runner)
            with patch.dict(os.environ, {
                "IPTABLES_HELPER_PATH": helper.name,
                "PKEXEC_PATH": "pkexec",
            }):
                with patch("firewall_manager.has_net_admin", return_value=False):
                    with patch("firewall_manager.shutil.which", return_value="/usr/bin/pkexec"):
                        result = manager.perform_privileged(
                            "block-ip", "203.0.113.8", "outgoing"
                        )

        self.assertEqual(result, {"changed": True})
        self.assertEqual(
            calls,
            [("pkexec", [helper.name, "block-ip", "203.0.113.8", "outgoing"])],
        )

    def test_reads_established_ipv4_ipv6_connections_with_process_pid_and_scope(self):
        tcp_output = "\n".join([
            'ESTAB 0 0 192.168.1.20:45120 1.1.1.1:443 users:(("browser",pid=1234,fd=8))',
            'ESTAB 0 0 [2001:db8::2]:45121 [2606:4700:4700::1111]:443 users:(("browser",pid=1234,fd=9))',
            'SYN-SENT 0 1 192.168.1.20:45122 8.8.8.8:443 users:(("other",pid=5678,fd=3))',
        ])
        udp_output = 'UNCONN 0 0 192.168.1.20:53000 192.168.1.1:53 users:(("resolver",pid=44,fd=2))'
        calls = []

        def fake_run(args, capture_output, text, timeout, check):
            calls.append(args)
            output = tcp_output if "-t" in args else udp_output
            return subprocess.CompletedProcess(args, 0, output, "")

        with patch("firewall_manager.subprocess.run", side_effect=fake_run):
            result = read_connections()

        self.assertEqual(result["total"], 3)
        tcp_connections = [item for item in result["items"] if item["protocol"] == "TCP"]
        self.assertEqual(len(tcp_connections), 2)
        self.assertTrue(all(item["status"] == "Estabelecida" for item in tcp_connections))
        self.assertEqual(tcp_connections[0]["pid"], 1234)
        self.assertEqual(tcp_connections[0]["process"], "browser")
        self.assertEqual(tcp_connections[0]["scope"], "external")
        self.assertEqual(tcp_connections[0]["port"], 443)
        self.assertEqual(tcp_connections[0]["risk"], "Não avaliado")
        self.assertEqual(result["items"][-1]["scope"], "local")
        self.assertTrue(any("state" in args and "established" in args for args in calls))


if __name__ == "__main__":
    unittest.main()
