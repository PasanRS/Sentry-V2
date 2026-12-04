#!/usr/bin/env python3
"""Report vendor patch status separately from local mitigation evidence."""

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
from dataclasses import asdict, dataclass
from pathlib import Path


OSV_ENDPOINT = "https://api.osv.dev/v1/query"
ARCH_ADVISORIES = "https://security.archlinux.org/issues/all.json"
RESPONSE_LIMIT = 32 * 1024 * 1024
AUDITED_MODULES = ("algif_aead", "esp4", "esp6", "espintcp", "rxrpc", "ip_vs", "nfsd", "bluetooth", "nfc")


@dataclass
class KernelPackage:
    vendor: str
    release: str
    name: str
    version: str


@dataclass
class AdvisoryFinding:
    cve: str
    family: str
    severity: str
    vendor_status: str
    mitigation_status: str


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


def parse_semver(text: str) -> tuple[int, ...] | None:
    m = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", text.strip())
    if not m:
        return None
    return tuple(int(p) for p in m.groups(default="0"))


def identify_booted_package(running: str, os_info: dict[str, str]) -> KernelPackage | None:
    candidates = (f"linux-image-{running}", f"linux-image-unsigned-{running}")
    for image in candidates:
        fields = command(
            "dpkg-query",
            "-W",
            r"-f=${db:Status-Status}\t${Version}\t${source:Package}\t${source:Version}\t${Maintainer}",
            image,
        ).split("\t")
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

    for rpm_path in (f"/boot/vmlinuz-{running}", f"/usr/lib/modules/{running}/vmlinuz"):
        if Path(rpm_path).is_file():
            out = command("rpm", "-qf", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}", rpm_path)
            if "\t" in out:
                name, ver = out.split("\t", 1)
                vendor = os_info.get("ID", "RPM").capitalize()
                return KernelPackage(vendor, os_info.get("VERSION_ID", ""), name, ver)
    return None


def collect_local_controls() -> dict[str, object]:
    effective = command("modprobe", "-c")
    blacklisted: set[str] = set()
    for line in effective.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "blacklist":
            blacklisted.add(parts[1])
        elif len(parts) >= 3 and parts[0] == "install" and parts[2] in {"/bin/false", "/bin/true"}:
            blacklisted.add(parts[1])

    modules: dict[str, str] = {}
    for mod in AUDITED_MODULES:
        if Path("/sys/module", mod).exists():
            modules[mod] = "loaded"
        elif mod in blacklisted:
            modules[mod] = "blacklisted"
        else:
            modules[mod] = "unloaded-not-blacklisted"

    ipv6_disabled = command("sysctl", "-n", "net.ipv6.conf.all.disable_ipv6") == "1"
    if not Path("/proc/sys/net/ipv6").exists():
        ipv6_disabled = True

    yama = command("sysctl", "-n", "kernel.yama.ptrace_scope") or "unavailable"
    unpriv_userns = command("sysctl", "-n", "kernel.unprivileged_userns_clone") or "unavailable"
    usb_auth = ""
    usb_path = Path("/sys/module/usbcore/parameters/authorized_default")
    if usb_path.is_file():
        try:
            usb_auth = usb_path.read_text().strip()
        except OSError:
            pass

    legacy_xtables = False
    for proc_file in ("/proc/net/ip_tables_names", "/proc/net/ip6_tables_names"):
        p = Path(proc_file)
        if p.is_file():
            try:
                if p.read_text().strip():
                    legacy_xtables = True
            except OSError:
                pass

    firewall_approved = Path("/var/lib/sentry/firewall-approved.nft").is_file()
    bt_active = command("systemctl", "is-active", "bluetooth.service") == "active"

    return {
        "yama_ptrace_scope": yama,
        "ipv6_disabled": ipv6_disabled,
        "unprivileged_userns_clone": unpriv_userns,
        "usb_authorized_default": usb_auth or "unavailable",
        "legacy_xtables_loaded": legacy_xtables,
        "sentry_firewall_approved": firewall_approved,
        "bluetooth_service_active": bt_active,
        "modules": modules,
    }


def evaluate_mitigation(key: str, controls: dict[str, object]) -> str:
    mods: dict[str, str] = controls["modules"]  # type: ignore[assignment]
    if key.startswith("mod:"):
        names = key.split(":", 1)[1].split(",")
        states = {n: mods.get(n, "unknown") for n in names}
        if all(s == "blacklisted" for s in states.values()):
            return f"mitigated locally ({', '.join(names)} blacklisted)"
        if any(s == "loaded" for s in states.values()):
            loaded = [n for n, s in states.items() if s == "loaded"]
            return f"NOT mitigated ({', '.join(loaded)} loaded)"
        return f"partial (unloaded, not blacklisted: {', '.join(names)})"
    if key == "yama_ptrace":
        scope = str(controls["yama_ptrace_scope"])
        if scope in {"2", "3"}:
            return f"hardened locally (yama.ptrace_scope={scope})"
        return f"not restricted (yama.ptrace_scope={scope})"
    if key == "ipv6_disabled":
        return "mitigated locally (IPv6 disabled)" if controls["ipv6_disabled"] else "NOT mitigated (IPv6 active)"
    if key == "bluetooth_block":
        bt_mod = mods.get("bluetooth", "unknown")
        if bt_mod == "blacklisted" and not controls["bluetooth_service_active"]:
            return "mitigated locally (Bluetooth blocked & blacklisted)"
        if not controls["bluetooth_service_active"]:
            return "reduced exposure (bluetooth.service inactive)"
        return "reduced via private stealth; block BT for full mitigation"
    if key == "usb_auth":
        if controls["usb_authorized_default"] == "0":
            return "hardened locally (new USB authorization required)"
        return "not restricted (usbcore.authorized_default!=0)"
    if key == "nft_only":
        if not controls["legacy_xtables_loaded"] and controls["sentry_firewall_approved"]:
            return "mitigated locally (nftables-only; no legacy x_tables)"
        return "legacy x_tables loaded or Sentry firewall inactive"
    if key == "unpriv_userns":
        val = str(controls["unprivileged_userns_clone"])
        if val == "0":
            return "mitigated locally (unprivileged_userns_clone=0)"
        return "kernel patch required (unprivileged userns allowed)"
    if key == "firewall_drop":
        if controls["sentry_firewall_approved"]:
            return "exposure reduced (Sentry default-deny inbound active)"
        return "kernel patch required"
    return "kernel patch required (no local module workaround)"


def evaluate_vendor_status(
    running: str,
    package: KernelPackage | None,
    upstream_fixed: str,
    debian12: str,
    debian13: str,
) -> str:
    if package and package.vendor == "Debian":
        version = {"12": debian12, "13": debian13}.get(package.release, "unknown")
        if version == "not-affected":
            return "vendor marks release not affected"
        if version != "unknown":
            comparison = subprocess.run(
                ["dpkg", "--compare-versions", package.version, "ge", version],
                check=False,
            )
            if comparison.returncode == 0:
                return f"PATCHED (meets Debian {version})"
            if comparison.returncode == 1:
                return f"VULNERABLE (below Debian {version})"

    # Non-Debian or unknown vendor fix: provide honest upstream semver heuristic only when major.minor matches or exceeds
    run_ver = parse_semver(running)
    fix_ver = parse_semver(upstream_fixed) if upstream_fixed not in {"unknown", "not-affected"} else None
    if run_ver and fix_ver:
        if run_ver[:2] > fix_ver[:2]:
            return f"likely patched (running {running.split('-')[0]} > upstream {upstream_fixed}; verify vendor)"
        if run_ver[:2] == fix_ver[:2]:
            if run_ver >= fix_ver:
                return f"meets upstream {upstream_fixed} (verify vendor backports)"
            return f"BELOW upstream {upstream_fixed} (update kernel or verify vendor backport)"
        return f"older branch than {upstream_fixed} (run --refresh to check vendor backports)"
    return "vendor fix status unknown (run --refresh)"


def review_advisories(
    running: str, package: KernelPackage | None, controls: dict[str, object]
) -> list[AdvisoryFinding]:
    data = Path(__file__).resolve().parent.parent / "config/kernel-advisories.tsv"
    findings: list[AdvisoryFinding] = []
    for line in data.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) == 4:
            cve, family, debian12, debian13 = parts
            severity, upstream_fixed, mitigation_key = "HIGH", "unknown", "kernel_patch"
        else:
            cve, family, severity, upstream_fixed, debian12, debian13, mitigation_key = parts[:7]
        v_status = evaluate_vendor_status(running, package, upstream_fixed, debian12, debian13)
        m_status = evaluate_mitigation(mitigation_key, controls)
        findings.append(AdvisoryFinding(cve, family, severity, v_status, m_status))
    return findings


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
    matches: set[str] = set()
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
    matches: set[str] = set()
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", help="query public vendor advisory data for the booted package")
    parser.add_argument("--json", action="store_true", help="emit structured JSON output")
    options = parser.parse_args()

    running = os.uname().release
    package = identify_booted_package(running, os_release())
    controls = collect_local_controls()
    findings = review_advisories(running, package, controls)

    live_matches: list[str] | None = None
    live_error: str | None = None
    exit_code = 0

    if options.refresh:
        if not package or (package.vendor not in {"Debian", "Ubuntu", "Arch"}) or (package.vendor != "Arch" and not package.release):
            live_error = "Live advisory lookup unavailable for the identified kernel package."
            exit_code = 2
        else:
            try:
                raw = arch_matches(package) if package.vendor == "Arch" else osv_matches(package)
                live_matches = sorted(raw)
                if live_matches:
                    exit_code = 1
            except (OSError, ValueError, TypeError, urllib.error.URLError) as error:
                live_error = f"Live advisory lookup failed: {error}"
                exit_code = 2

    if options.json:
        print(
            json.dumps(
                {
                    "running_kernel": running,
                    "package": asdict(package) if package else None,
                    "findings": [asdict(f) for f in findings],
                    "controls": controls,
                    "live_matches": live_matches,
                    "live_error": live_error,
                },
                indent=2,
            )
        )
        return exit_code

    print(f"Running kernel: {running}")
    if package:
        print(f"Package:        {package.vendor} {package.name} {package.version}")
    else:
        print("Package:        could not identify a supported vendor package for the running kernel")

    print("\nKernel CVE Audit (Vendor Patch Status vs. Local Mitigation — reported separately)")
    print(f"  {'CVE':<17} {'SEV':<9} {'FAMILY':<23} {'VENDOR PATCH STATUS':<42} LOCAL MITIGATION")
    print("  " + "─" * 124)
    for f in findings:
        print(f"  {f.cve:<17} {f.severity:<9} {f.family:<23} {f.vendor_status:<42} {f.mitigation_status}")

    print("\nLocal Controls & Module Evidence")
    print(f"  Yama ptrace_scope:      {controls['yama_ptrace_scope']}")
    print(f"  IPv6 disabled:          {controls['ipv6_disabled']}")
    print(f"  USB authorized_default: {controls['usb_authorized_default']}")
    print(f"  Legacy x_tables active: {controls['legacy_xtables_loaded']}")
    print(f"  Sentry firewall saved:  {controls['sentry_firewall_approved']}")
    mods: dict[str, str] = controls["modules"]  # type: ignore[assignment]
    for mod, state in mods.items():
        print(f"  module {mod:<12}     {state}")

    if options.refresh:
        print("\nLive Feed Results")
        if live_error:
            print(f"  {live_error}", file=sys.stderr)
        elif live_matches:
            for adv in live_matches:
                print(f"  {adv}")
        else:
            print("  The queried feed returned no unpatched matching records for this package version.")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
