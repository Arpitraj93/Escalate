import re
from core.runner import run
from core.judge import judge_version
from core.findings import Finding


def _version_check(command, component, extract_pattern):
    result = run(command)
    if not result.ok and not result.stdout:
        return []
    match = re.search(extract_pattern, result.stdout)
    if not match:
        return []
    version = match.group(1)
    findings = judge_version(component, version, source_check="version_sweep")
    if not findings:
        findings.append(Finding(
            technique=f"{component} version check",
            target=f"{component} {version}",
            severity="info",
            confidence="confirmed",
            detected_via=f"checking {component} version",
            remediation=f"no known vuln matched for this {component} version - keep it "
                        f"updated as a matter of routine",
            source_check="version_sweep",
        ))
    return findings


def check_versions():
    """Sweeps kernel/openssh/polkit/docker versions against vulndb.json."""
    findings = []
    findings += _version_check("uname -r", "kernel_linux", r"(\d+\.\d+\.\d+)")
    findings += _version_check("ssh -V 2>&1", "openssh", r"OpenSSH_(\d+\.\d+)")
    findings += _version_check("pkexec --version 2>&1", "polkit", r"(\d+\.\d+)")
    findings += _version_check("docker --version 2>&1", "docker", r"(\d+\.\d+\.\d+)")
    return findings
