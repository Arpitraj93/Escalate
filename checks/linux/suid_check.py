from core.runner import run
from core.judge import judge_binary
from core.findings import Finding


def check_suid():
    """find / -perm -4000 -> cross-check each binary against GTFOBins SUID list."""
    result = run("find / -xdev -perm -4000 -type f 2>/dev/null")
    findings = []
    if not result.stdout:
        return findings

    paths = [p for p in result.stdout.splitlines() if p.strip()]
    for path in paths:
        binary_name = path.split("/")[-1]
        finding = judge_binary(binary_name, "suid", source_check="suid")
        if finding:
            finding.target = path  # show full path, not just binary name
            finding.detected_via = "find / -xdev -perm -4000 -type f, matched against gtfobins.json"
            findings.append(finding)

    if not findings and paths:
        # nothing matched GTFOBins but binaries exist - still report as info
        findings.append(Finding(
            technique="SUID binaries present",
            target=f"{len(paths)} SUID binaries found, none matched known bypasses",
            severity="info",
            confidence="confirmed",
            detected_via="checking for SUID binaries",
            remediation="periodically audit this list for anything unexpected or "
                        "non-package-managed - GTFOBins coverage isn't exhaustive",
            source_check="suid",
        ))
    return findings


def check_sgid():
    """find / -perm -2000 -> same GTFOBins cross-ref, SGID context."""
    result = run("find / -xdev -perm -2000 -type f 2>/dev/null")
    findings = []
    if not result.stdout:
        return findings

    paths = [p for p in result.stdout.splitlines() if p.strip()]
    for path in paths:
        binary_name = path.split("/")[-1]
        # GTFOBins doesn't separately tag "sgid" in our local db, reuse the
        # suid hint since exploitation technique is the same shell-drop pattern
        finding = judge_binary(binary_name, "suid", source_check="sgid")
        if finding:
            finding.technique = "SGID binary - GTFOBins bypass"
            finding.target = path
            finding.detected_via = "find / -xdev -perm -2000 -type f, matched against gtfobins.json"
            finding.remediation = f"remove the SGID bit (chmod -s {path}) unless it's genuinely required"
            findings.append(finding)

    if not findings and paths:
        findings.append(Finding(
            technique="SGID binaries present",
            target=f"{len(paths)} SGID binaries found, none matched known bypasses",
            severity="info",
            confidence="confirmed",
            detected_via="checking for SGID binaries",
            remediation="periodically audit this list for anything unexpected or "
                        "non-package-managed - GTFOBins coverage isn't exhaustive",
            source_check="sgid",
        ))
    return findings
