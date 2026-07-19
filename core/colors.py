class C:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    GREY = '\033[90m'
    BOLD = '\033[1m'
    RESET = '\033[0m'


_LEVEL_STYLE = {
    "vuln":  (C.RED, "[VULN]"),
    "safe":  (C.GREEN, "[OK]"),
    "warn":  (C.YELLOW, "[CHECK]"),
    "info":  (C.CYAN, "[*]"),
    "raw":   (C.GREY, ""),
}

_SEVERITY_LEVEL = {
    "critical": "vuln",
    "high": "vuln",
    "medium": "warn",
    "low": "warn",
    "info": "safe",
}


def status(msg, level="info"):
    color, tag = _LEVEL_STYLE.get(level, _LEVEL_STYLE["info"])
    prefix = f"{color}{tag}{C.RESET} " if tag else f"{color}"
    suffix = C.RESET if not tag else ""
    print(f"{prefix}{msg}{suffix}")


def print_finding(finding):
    level = _SEVERITY_LEVEL.get(finding.severity, "warn")
    color, _ = _LEVEL_STYLE[level]
    tag = f"[{finding.severity.upper()}]"
    line = f"{color}{C.BOLD}{tag:<10}{C.RESET}{color} {finding.technique} -> {finding.target}{C.RESET}"
    print(line)
    if finding.reference:
        print(f"    {C.GREY}ref: {finding.reference} ({finding.confidence}){C.RESET}")
    if finding.detected_via:
        print(f"    {C.GREY}found via: {finding.detected_via}{C.RESET}")
    if finding.exploit_hint:
        print(f"    {C.CYAN}try: {finding.exploit_hint}{C.RESET}")
    if finding.remediation:
        print(f"    {C.GREEN}fix: {finding.remediation}{C.RESET}")


def raw(msg):
    print(f"{C.GREY}{msg}{C.RESET}")
