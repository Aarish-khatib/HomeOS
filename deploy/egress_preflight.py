"""Read-only Debian pre-install check for managed Docker network coverage."""

import ipaddress
import json
import os
import re
import subprocess
import sys


def verify_registry_coverage(registry_path, docker):
    """Raise ValueError unless every Docker HomeOS network matches the registry."""
    names = [line.decode("utf-8", "strict") for line in
             docker("network", "ls", "--format", "{{.Name}}").splitlines()]
    homeos_names = sorted(name for name in names if name.startswith("homeos_"))
    if len(homeos_names) > 12_288 or any(not name or len(name) > 255 for name in homeos_names):
        raise ValueError("Docker HomeOS network inventory is invalid or too large")
    if os.path.lexists(registry_path):
        st = os.lstat(registry_path)
        if not os.path.isfile(registry_path) or os.path.islink(registry_path) or st.st_uid != 0 or st.st_mode & 0o077:
            raise ValueError("HomeOS app-egress registry ownership or mode is unsafe")
        with open(registry_path, "rb") as stream:
            raw = stream.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("HomeOS app-egress registry exceeds the safety limit")
        registry = json.loads(raw)
        if not isinstance(registry, dict) or registry.get("version") != 1 or not isinstance(registry.get("apps"), list):
            raise ValueError("HomeOS app-egress registry is malformed")
    else:
        registry = {"apps": []}

    assignments = {}
    for app in registry["apps"]:
        if not isinstance(app, dict) or not isinstance(app.get("appId"), str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", app["appId"]):
            raise ValueError("HomeOS app-egress registry has an invalid app record")
        grants = app.get("grants")
        records = app.get("assignments")
        if not isinstance(grants, dict) or not isinstance(records, list):
            raise ValueError("HomeOS app-egress registry has invalid grants or assignments")
        expected_roles = {"app"} | ({"lan"} if grants.get("lan") is True else set()) | ({"internet"} if grants.get("internet") is True else set())
        if grants.get("lan") not in (True, False) or grants.get("internet") not in (True, False) or len(records) != len(expected_roles):
            raise ValueError("HomeOS app-egress registry has inconsistent grants")
        for record in records:
            if not isinstance(record, dict) or record.get("name") not in expected_roles:
                raise ValueError("HomeOS app-egress registry has an unexpected network role")
            role = record["name"]
            name = "homeos_" + app["appId"] + "_" + role
            if name in assignments:
                raise ValueError("HomeOS app-egress registry has duplicate network assignments")
            try:
                ipv4 = ipaddress.ip_network(record["ipv4"], strict=True)
                ipv6 = ipaddress.ip_network(record["ipv6"], strict=True) if record.get("ipv6") else None
            except (KeyError, ValueError, TypeError):
                raise ValueError("HomeOS app-egress registry contains malformed CIDRs")
            if ipv4.version != 4 or not ipv4.is_private or ipv4.is_link_local or ipv4.is_loopback:
                raise ValueError("HomeOS app-egress registry contains an unsafe IPv4 range")
            if ipv6 is not None and (ipv6.version != 6 or ipv6.prefixlen != 64 or not ipv6.network_address.is_private or ipv6.network_address not in ipaddress.ip_network("fc00::/7")):
                raise ValueError("HomeOS app-egress registry contains an unsafe IPv6 range")
            assignments[name] = (ipv4, ipv6)
            expected_roles.remove(role)
        if expected_roles:
            raise ValueError("HomeOS app-egress registry is missing a granted network")

    if set(homeos_names) - set(assignments):
        raise ValueError("Docker contains HomeOS networks absent from the policy registry")
    for name in homeos_names:
        match = re.fullmatch(r"homeos_([a-z0-9][a-z0-9._-]{0,62})_(app|lan|internet)", name)
        if not match:
            raise ValueError("Docker contains an unrecognized HomeOS network name")
        app_id, role = match.groups()
        raw = docker("network", "inspect", "--format", "{{json .}}", name)
        info = json.loads(raw)
        expected_alias = "private" if role == "app" else role
        if (info.get("Name") != name or info.get("Driver") != "bridge" or info.get("Scope") != "local" or
            info.get("Internal") is not (role == "app") or info.get("EnableIPv4") is not True or
            info.get("Attachable") is not False or info.get("Ingress") is not False or info.get("ConfigOnly") is not False or
            info.get("Options") not in ({}, None) or info.get("IPAM", {}).get("Driver") != "default" or
            info.get("IPAM", {}).get("Options") not in ({}, None) or
            info.get("Labels", {}).get("com.docker.compose.project") != app_id or
            info.get("Labels", {}).get("com.docker.compose.network") != expected_alias):
            raise ValueError("A Docker HomeOS network does not match its expected Compose contract")
        ipam = info.get("IPAM", {}).get("Config", [])
        if not isinstance(ipam, list) or not 1 <= len(ipam) <= 2:
            raise ValueError("A Docker HomeOS network has unsupported IPAM")
        found4, found6 = None, None
        for item in ipam:
            if item.get("IPRange"):
                raise ValueError("A Docker HomeOS network uses an unpreservable IP range")
            prefix = ipaddress.ip_network(item.get("Subnet", ""), strict=True)
            gateway = item.get("Gateway")
            if gateway and ipaddress.ip_address(gateway) != prefix.network_address + 1:
                raise ValueError("A Docker HomeOS network has an unexpected gateway")
            if prefix.version == 4:
                if found4 is not None:
                    raise ValueError("A Docker HomeOS network has duplicate IPv4 ranges")
                found4 = prefix
            else:
                if found6 is not None:
                    raise ValueError("A Docker HomeOS network has duplicate IPv6 ranges")
                found6 = prefix
        expected4, expected6 = assignments[name]
        if found4 != expected4 or found6 != expected6 or bool(info.get("EnableIPv6")) != (expected6 is not None):
            raise ValueError("A Docker HomeOS network's observed IPAM differs from its registry assignment")


def main():
    registry_path = sys.argv[1]

    def docker(*args):
        result = subprocess.run(["/usr/bin/docker", *args], check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=20)
        if len(result.stdout) > 1_048_576:
            raise ValueError("Docker output exceeds the safety limit")
        return result.stdout

    try:
        verify_registry_coverage(registry_path, docker)
        print("HomeOS app-egress preflight passed: every existing HomeOS network matches the policy registry.")
        return 0
    except Exception as exc:
        print("HomeOS app-egress preflight refused the package change: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
