#!/usr/bin/env python3
"""Report package evidence for the running kernel and local mitigations."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


OSV_ENDPOINT = "https://api.osv.dev/v1/query"
ARCH_ADVISORIES = "https://security.archlinux.org/issues/all.json"
RESPONSE_LIMIT = 32 * 1024 * 1024


@dataclass
class KernelPackage:
    vendor: str
    release: str
    name: str
    version: str


def command(*args: str) -> str:
    try:
        result = subprocess.run(args, check=True, capture_output=True, text=True, timeout=8)
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout.strip()


def os_release() -> dict[str, str]:
    values = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            key, separator, raw = line.partition("=")
            if separator and key in {"ID", "ID_LIKE", "VERSION_ID"}:
                words = shlex.split(raw)
                if words:
                    values[key] = words[0]
    except (OSError, ValueError):
        pass
    return values


def identify_booted_package(running: str, os_info: dict[str, str]) -> KernelPackage | None:
    candidates = (f"linux-image-{running}", f"linux-image-unsigned-{running}")
    for image in candidates:
        fields = command("dpkg-query", "-W", r"-f=${db:Status-Status}\t${Version}\t${source:Package}\t${source:Version}\t${Maintainer}", image).split("\t")
        if len(fields) != 5 or fields[0] != "installed":
            continue
        _, version, source, source_version, maintainer = fields
        release = os_info.get("VERSION_ID", "")
        if os_info.get("ID") == "ubuntu" and "Ubuntu" in maintainer:
            return KernelPackage("Ubuntu", release, source, source_version)
        if "Debian Kernel Team" in maintainer and source in {"linux", "linux-signed-amd64", "linux-signed-arm64"}:
            declared = re.search(r"\+deb([0-9]+)(?:[-.]|$)", running)
            if declared:
                release = declared.group(1)
            elif os_info.get("ID") != "debian":
                release = ""
            return KernelPackage("Debian", release, "linux", version)

    kernel_file = Path("/usr/lib/modules", running, "vmlinuz")
    if kernel_file.is_file() and (
        os_info.get("ID") == "arch" or "arch" in os_info.get("ID_LIKE", "").split()
    ):
        name = command("pacman", "-Qqo", str(kernel_file))
        package = command("pacman", "-Q", name).split()
        if len(package) == 2 and package[0] == name:
            return KernelPackage("Arch", "", name, package[1])
    return None


def reviewed_advisories(package: KernelPackage | None) -> None:
    data = Path(__file__).resolve().parent.parent / "config/kernel-advisories.tsv"
    print("\nBundled kernel advisory checks")
    for line in data.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        cve, family, debian12, debian13 = line.split("\t")
        evidence = "vendor fix status unknown from bundled data"
        if package and package.vendor == "Debian":
            version = {"12": debian12, "13": debian13}.get(package.release, "unknown")
            if version == "not-affected":
                evidence = "vendor marks this release not affected"
            elif version != "unknown":
                comparison = subprocess.run(
                    ["dpkg", "--compare-versions", package.version, "ge", version], check=False
                )
                if comparison.returncode == 0:
                    evidence = f"meets verified Debian fix version {version}"
                elif comparison.returncode == 1:
                    evidence = f"below verified Debian fix version {version}"
        print(f"  {cve}  {family:<20} {evidence}")


def read_json(url: str, payload: dict | None = None) -> object:
    options = {"data": json.dumps(payload).encode(), "headers": {"Content-Type": "application/json"}} if payload else {}
    with urllib.request.urlopen(urllib.request.Request(url, **options), timeout=15) as response:
        body = response.read(RESPONSE_LIMIT + 1)
    if len(body) > RESPONSE_LIMIT:
        raise ValueError("advisory response exceeded the size limit")
    return json.loads(body)


def osv_matches(package: KernelPackage) -> set[str]:
    query = {
        "package": {"name": package.name, "ecosystem": f"{package.vendor}:{package.release}"},
        "version": package.version,
    }
    matches = set()
    for _ in range(25):
        page = read_json(OSV_ENDPOINT, query)
        if not isinstance(page, dict):
            raise ValueError("unexpected OSV response")
        for entry in page.get("vulns", []):
            candidates = [entry.get("id", ""), *entry.get("aliases", [])]
            matches.update(cve for cve in candidates if re.fullmatch(r"CVE-\d{4}-\d+", cve))
            if not any(cve.startswith("CVE-") for cve in candidates):
                if re.fullmatch(r"[A-Za-z0-9_.-]+", entry.get("id", "")):
                    matches.add(entry["id"])
        if not page.get("next_page_token"):
            return matches
        query["page_token"] = page["next_page_token"]
    raise ValueError("advisory response exceeded the pagination limit")


def arch_matches(package: KernelPackage) -> set[str]:
    groups = read_json(ARCH_ADVISORIES)
    if not isinstance(groups, list):
        raise ValueError("unexpected Arch advisory response")
    matches = set()
    for group in groups:
        if package.name not in group.get("packages", []):
            continue
        introduced = group.get("affected")
        fixed = group.get("fixed")
        if not introduced or group.get("status") in {"Not affected", "Unknown"}:
            continue
        if command("vercmp", package.version, introduced) not in {"0", "1"}:
            continue
        if fixed and command("vercmp", package.version, fixed) in {"0", "1"}:
            continue
        matches.update(cve for cve in group.get("issues", []) if re.fullmatch(r"CVE-\d{4}-\d+", cve))
    return matches


def report_local_mitigations() -> None:
    print("\nLocal controls")
    scope = command("sysctl", "-n", "kernel.yama.ptrace_scope") or "unavailable"
    print(f"  Yama ptrace_scope: {scope}")
    effective = command("modprobe", "-c")
    rules = {line.split()[1] for line in effective.splitlines() if line.startswith("blacklist ") and len(line.split()) >= 2}
    for module in ("esp4", "esp6", "rxrpc", "ip_vs", "algif_aead"):
        if Path("/sys/module", module).exists():
            evidence = "present in the running kernel"
        elif module in rules:
            evidence = "modprobe blacklist entry present"
        else:
            evidence = "no active module or modprobe blacklist found"
        print(f"  {module}: {evidence}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="query public vendor advisory data for the booted package")
    options = parser.parse_args()
    running = os.uname().release
    package = identify_booted_package(running, os_release())
    print(f"Running kernel: {running}")
    if package:
        print(f"Package: {package.vendor} {package.name} {package.version}")
    else:
        print("Package: could not identify a supported vendor package for the running kernel")
    reviewed_advisories(package)
    report_local_mitigations()

    if not options.refresh:
        return 0
    if not package or (package.vendor != "Arch" and not package.release):
        print("Live advisory lookup unavailable for the identified kernel.", file=sys.stderr)
        return 2
    try:
        matches = arch_matches(package) if package.vendor == "Arch" else osv_matches(package)
    except (OSError, ValueError, TypeError, urllib.error.URLError) as error:
        print(f"Live advisory lookup failed: {error}", file=sys.stderr)
        return 2
    print("\nLive feed results")
    for advisory in sorted(matches):
        print(f"  {advisory}")
    if not matches:
        print("  The queried feed returned no matching records for this package version.")
    return 1 if matches else 0


if __name__ == "__main__":
    raise SystemExit(main())
