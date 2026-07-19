from dataclasses import dataclass, field


@dataclass
class Finding:
    """
    One judged result from a check. Every check module returns a list
    of these instead of raw text, so judge.py and the printer never
    have to re-parse anything.
    """
    technique: str          # e.g. "SUID binary"
    target: str              # e.g. "/usr/bin/find"
    severity: str             # critical / high / medium / low / info
    confidence: str           # confirmed / likely / needs-manual-check
    detected_via: str = ""    # the actual command/method used to find this
    exploit_hint: str = ""    # command or pointer, not a full walkthrough
    remediation: str = ""     # what an admin should do to fix this finding
    source_check: str = ""    # which check module produced this
    reference: str = ""       # CVE id / GTFOBins name / etc.

    def dedupe_key(self):
        # same pattern as HackerRecon's url+method+field_name key
        return f"{self.technique}|{self.target}"


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CONFIDENCE_ORDER = {"confirmed": 0, "likely": 1, "needs-manual-check": 2}


def sort_findings(findings):
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), CONFIDENCE_ORDER.get(f.confidence, 9))
    )


def dedupe_findings(findings):
    seen = {}
    for f in findings:
        key = f.dedupe_key()
        if key not in seen:
            seen[key] = f
    return list(seen.values())
