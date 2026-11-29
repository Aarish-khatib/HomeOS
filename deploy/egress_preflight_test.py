import json
import ipaddress
import os
import tempfile
import unittest

from egress_preflight import verify_registry_coverage


APP_NAME = "homeos_reader_app"


def registry(ipv4="10.50.0.0/24"):
    return {
        "version": 1,
        "ipv4Pool": "10.240.0.0/12",
        "ipv6Pool": "fd12:3456:789a::/48",
        "managementCIDRs": [],
        "apps": [{
            "appId": "reader",
            "grants": {"lan": False, "internet": False},
            "assignments": [{"name": "app", "ipv4": ipv4, "ipv6": "fd12:3456:789a::/64", "imported": True}],
        }],
    }


def network(subnet="10.50.0.0/24", project="reader"):
    return {
        "Name": APP_NAME,
        "Driver": "bridge",
        "Scope": "local",
        "EnableIPv4": True,
        "EnableIPv6": True,
        "Internal": True,
        "Attachable": False,
        "Ingress": False,
        "ConfigOnly": False,
        "Labels": {"com.docker.compose.project": project, "com.docker.compose.network": "private"},
        "Options": {},
        "IPAM": {"Driver": "default", "Options": {}, "Config": [
            {"Subnet": subnet, "Gateway": str(ipaddress.ip_network(subnet).network_address + 1)},
            {"Subnet": "fd12:3456:789a::/64", "Gateway": "fd12:3456:789a::1"},
        ]},
    }


class FakeDocker:
    def __init__(self, names=(), inspections=None, error=None):
        self.names = names
        self.inspections = inspections or {}
        self.error = error

    def __call__(self, *args):
        if self.error:
            raise self.error
        if args == ("network", "ls", "--format", "{{.Name}}"):
            return "\n".join(self.names).encode()
        if len(args) == 5 and args[:3] == ("network", "inspect", "--format") and args[3] == "{{json .}}":
            return json.dumps(self.inspections[args[4]]).encode()
        raise AssertionError("unexpected Docker command: " + repr(args))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.registry_path = os.path.join(self.temp.name, "registry.json")

    def tearDown(self):
        self.temp.cleanup()

    def write_registry(self, value):
        with open(self.registry_path, "w", encoding="utf-8") as stream:
            json.dump(value, stream)
        os.chmod(self.registry_path, 0o600)

    def test_no_registry_and_no_homeos_networks_is_allowed(self):
        verify_registry_coverage(self.registry_path, FakeDocker())

    def test_valid_existing_ipv4_ipv6_network_matches_registry(self):
        self.write_registry(registry())
        verify_registry_coverage(self.registry_path, FakeDocker([APP_NAME], {APP_NAME: network()}))

    def test_existing_network_without_registry_is_refused(self):
        with self.assertRaisesRegex(ValueError, "absent from the policy registry"):
            verify_registry_coverage(self.registry_path, FakeDocker([APP_NAME]))

    def test_stale_subnet_is_refused(self):
        self.write_registry(registry())
        with self.assertRaisesRegex(ValueError, "observed IPAM differs"):
            verify_registry_coverage(self.registry_path, FakeDocker([APP_NAME], {APP_NAME: network("10.51.0.0/24")}))

    def test_mismatched_compose_project_is_refused(self):
        self.write_registry(registry())
        with self.assertRaisesRegex(ValueError, "Compose contract"):
            verify_registry_coverage(self.registry_path, FakeDocker([APP_NAME], {APP_NAME: network(project="temporary")}))

    def test_malformed_registry_and_unavailable_docker_are_refused(self):
        with open(self.registry_path, "w", encoding="utf-8") as stream:
            stream.write("{")
        os.chmod(self.registry_path, 0o600)
        with self.assertRaises(ValueError):
            verify_registry_coverage(self.registry_path, FakeDocker())
        with self.assertRaisesRegex(RuntimeError, "daemon unavailable"):
            verify_registry_coverage(self.registry_path, FakeDocker(error=RuntimeError("daemon unavailable")))


if __name__ == "__main__":
    unittest.main()
