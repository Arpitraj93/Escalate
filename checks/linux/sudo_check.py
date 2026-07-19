import re
from core.runner import run
from core.judge import judge_version, judge_binary
from core.findings import Finding


def check_sudo_version():
    """sudo -V -> parse version -> judge against vulndb."""
    result = run("sudo -V")
    findings = []
    if result.ok and result.stdout:
        first_line = result.stdout.splitlines()[0]
        match = re.search(r"(\d+\.\d+(\.\d+)?(p\d+)?)", first_line)
        if match:
            version = match.group(1)
            findings.extend(judge_version("sudo", version, source_check="sudo_version"))
            if not findings:
                findings.append(Finding(
                    technique="sudo version check",
                    target=f"sudo {version}",
                    severity="info",
                    confidence="confirmed",
                    detected_via="checking sudo version",
                    remediation="no known vuln for this version - keep sudo updated via "
                                "your package manager as a matter of routine",
                    source_check="sudo_version",
                ))
    return findings


def check_sudo_l():
    """
    sudo -l -> parse '(ALL) NOPASSWD: /path/to/bin' style lines
    -> cross-check each binary against GTFOBins sudo bypasses.

    Tries non-interactive first (-n). If that returns nothing, it likely
    means sudo has no cached timestamp yet (not that no rules exist), so
    we fall back to a normal interactive prompt instead of silently
    reporting zero findings - this was a real bug found on a live box:
    a NOPASSWD-visible rule was missed because -n failed silently.
    """
    result = run("sudo -l -n")
    if not result.ok or not result.stdout:
        result = run("sudo -l")  # will prompt for password if not cached

    findings = []
    if not result.ok or not result.stdout:
        return findings  # genuinely no rules visible even after prompting

    for line in result.stdout.splitlines():
        line = line.strip()
        if not line.startswith("(") and "NOPASSWD" not in line and "ALL" not in line:
            continue
        # crude but effective: pull the last path-looking token off the line
        tokens = line.split()
        for tok in tokens:
            if tok.startswith("/"):
                binary_name = tok.split("/")[-1]
                finding = judge_binary(binary_name, "sudo", source_check="sudo_l")
                if finding:
                    if "NOPASSWD" in line:
                        finding.confidence = "confirmed"
                        finding.exploit_hint += "  (NOPASSWD - no password needed)"
                    findings.append(finding)
    return findings
