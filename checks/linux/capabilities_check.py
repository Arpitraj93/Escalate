from core.runner import run
from core.findings import Finding

# capability -> (binary already having this cap is dangerous, hint)
_CAP_HINTS = {
    "cap_setuid": "binary can setuid() - check GTFOBins capabilities section for this binary",
    "cap_dac_override": "binary can bypass file read/write perms entirely",
    "cap_sys_admin": "near-root equivalent capability",
}


def check_capabilities():
    """getcap -r / -> flag any binary with a dangerous capability set."""
    result = run("getcap -r / 2>/dev/null")
    findings = []
    if not result.stdout:
        return findings

    for line in result.stdout.splitlines():
        if "=" not in line:
            continue
        path, caps = line.split("=", 1)
        path = path.strip()
        caps_lower = caps.lower()
        for cap, hint in _CAP_HINTS.items():
            if cap in caps_lower:
                findings.append(Finding(
                    technique="Dangerous capability set",
                    target=f"{path} ({caps.strip()})",
                    severity="critical",
                    confidence="confirmed",
                    reference=f"capability: {cap}",
                    detected_via="checking file capabilities",
                    exploit_hint=hint,
                    remediation=f"remove the capability (setcap -r {path}) unless a "
                                f"specific service genuinely needs it",
                    source_check="capabilities",
                ))
    return findings
