import json
import socket
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from unittest import mock

from netscan import __main__ as cli
from netscan import scanner


class ParsePortsTests(unittest.TestCase):
    def test_list_and_ranges(self):
        self.assertEqual(scanner.parse_ports("80, 22,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_common(self):
        self.assertIn(5432, scanner.parse_ports("common"))

    def test_bad_values(self):
        for spec in ["0", "70000", "90-80", ""]:
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                scanner.parse_ports(spec)


class TargetTests(unittest.TestCase):
    def test_private_range_lists_usable_hosts(self):
        hosts = scanner.targets("192.168.1.0/30")
        self.assertEqual(hosts, ["192.168.1.1", "192.168.1.2"])

    def test_single_address(self):
        self.assertEqual(scanner.targets("10.0.0.5/32"), ["10.0.0.5"])

    def test_public_range_needs_explicit_permission(self):
        with self.assertRaises(ValueError):
            scanner.targets("8.8.8.0/30")
        self.assertEqual(len(scanner.targets("8.8.8.0/30", allow_public=True)), 2)

    def test_huge_ranges_are_refused(self):
        with self.assertRaises(ValueError):
            scanner.targets("10.0.0.0/8")


class PortCheckTests(unittest.TestCase):
    def test_detects_a_listening_port(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            self.assertTrue(scanner.port_open("127.0.0.1", server.getsockname()[1]))

    def test_detects_a_closed_port(self):
        with socket.socket() as unused:
            unused.bind(("127.0.0.1", 0))
            port = unused.getsockname()[1]  # bound but not listening, so connections are refused
            self.assertFalse(scanner.port_open("127.0.0.1", port))


class ScanTests(unittest.TestCase):
    def test_scan_combines_discovery_ports_and_names(self):
        up = {"192.168.1.1", "192.168.1.2"}
        open_ports = {("192.168.1.1", 80), ("192.168.1.1", 443), ("192.168.1.2", 22)}
        with mock.patch.object(scanner, "ping", side_effect=lambda ip, t: ip in up), \
             mock.patch.object(scanner, "port_open", side_effect=lambda ip, p, timeout: (ip, p) in open_ports), \
             mock.patch.object(scanner, "reverse_dns", side_effect=lambda ip: "router.lan" if ip.endswith(".1") else ""):
            hosts = scanner.scan("192.168.1.0/29", [22, 80, 443])
        self.assertEqual([h.ip for h in hosts], ["192.168.1.1", "192.168.1.2"])
        self.assertEqual(hosts[0].open_ports, [80, 443])
        self.assertEqual(hosts[0].hostname, "router.lan")
        self.assertEqual(hosts[1].open_ports, [22])

    def test_host_that_blocks_ping_is_found_by_tcp(self):
        with mock.patch.object(scanner, "ping", return_value=False), \
             mock.patch.object(scanner, "port_open", side_effect=lambda ip, p, timeout: ip == "10.0.0.2" and p == 80), \
             mock.patch.object(scanner, "reverse_dns", return_value=""):
            hosts = scanner.scan("10.0.0.0/30", [80])
        self.assertEqual([h.ip for h in hosts], ["10.0.0.2"])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_json_output(self):
        fake = [scanner.Host("192.168.1.1", "router.lan", [80])]
        with mock.patch.object(cli, "scan", return_value=fake):
            code, out, _ = self.run_cli("192.168.1.0/24", "-f", "json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)[0]["open_ports"], [{"port": 80, "service": "http"}])

    def test_public_network_is_refused_with_exit_code_2(self):
        code, _, err = self.run_cli("1.1.1.0/24")
        self.assertEqual(code, 2)
        self.assertIn("not a private network", err)


if __name__ == "__main__":
    unittest.main()
