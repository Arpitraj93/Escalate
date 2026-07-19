import json
import os
import re
from core.findings import Finding

_DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

with open(os.path.join(_DATA_DIR, "vulndb.json")) as f:
    VULN_DB = json.load(f)

with open(os.path.join(_DATA_DIR, "gtfobins.json")) as f:
    GTFOBINS = json.load(f)


def _version_tuple(v):
    """Turn '1.9.5p2' or '5.15.0-91-generic' into a comparable tuple of ints."""
    v = v.strip()
    nums = re.findall(r"\d+", v)
    return tuple(int(n) for n in nums) if nums else (0,)


def version_lt(a, b):
    return _version_tuple(a) < _version_tuple(b)


def judge_version(component, version, source_check=""):
    """
    Looks up `component`'s `version` against vulndb.json.
    Returns a list of Findings - empty list (not None) if nothing matched,
    so the caller always prints something (no silent masking).
    """
    entries = VULN_DB.get(component, [])
    findings = []
    for entry in entries:
        if version_lt(version, entry["version_below"]):
            findings.append(Finding(
                technique=f"Vulnerable {component} version",
                target=f"{component} {version}",
                severity=entry["severity"],
                confidence="likely",
                detected_via=f"checking {component} version",
                reference=entry["flag"],
                exploit_hint=f"research {entry['flag']} for exploit details",
                remediation=f"upgrade {component} past the patched version for {entry['flag']} "
                            f"via your package manager (apt/yum update)",
                source_check=source_check,
            ))
    return findings


def judge_binary(binary_name, context, source_check=""):
    """
    context: 'suid' or 'sudo' - looks up binary_name in gtfobins.json
    Returns a Finding if it's a known bypass, else None.
    """
    entry = GTFOBINS.get(binary_name)
    if not entry or context not in entry:
        return None
    label = "SUID binary" if context == "suid" else "Sudo rule"
    return Finding(
        technique=f"{label} - GTFOBins bypass",
        target=binary_name,
        severity="critical",
        confidence="confirmed",
        detected_via=f"checking {binary_name} against known GTFOBins bypasses",
        reference=f"GTFOBins: {binary_name}",
        exploit_hint=entry[context],
        remediation=(f"remove the SUID bit (chmod -s {binary_name}) unless it's genuinely "
                     f"required" if context == "suid" else
                     f"remove this binary from the sudoers rule, or scope it with exact "
                     f"arguments instead of blanket access"),
        source_check=source_check,
    )
