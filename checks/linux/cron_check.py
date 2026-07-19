import os
import re
from core.runner import run
from core.findings import Finding


def _writable_by_us(path):
    return os.access(path, os.W_OK)


# command -> (exploit hint template, GTFOBins reference name)
# each of these has a real GTFOBins wildcard payload - the flag/option
# gets swallowed as an argument when a maliciously-named file expands
# into the command's argument list via the wildcard.
_WILDCARD_CMDS = {
    "tar":    ("touch -- '--checkpoint=1' 'shell.sh'; then set the checkpoint "
               "file's contents to --checkpoint-action=exec=sh\\ shell.sh",
               "GTFOBins: tar wildcard"),
    "rsync":  ("touch -- '-e sh shell.sh'  # rsync treats a leading '-e' "
               "filename as a flag, runs shell.sh as the remote-shell command",
               "GTFOBins: rsync wildcard"),
    "chown":  ("touch -- '--reference=/etc/shadow'  # forces chown to copy "
               "ownership from an arbitrary file you name",
               "GTFOBins: chown wildcard"),
    "chmod":  ("touch -- '--reference=/some/777/file'  # forces chmod to copy "
               "the mode of an arbitrary file you name",
               "GTFOBins: chmod wildcard"),
    "zip":    ("touch -- '-T' '-TT' 'id'  # zip's -T (test) + -TT (test "
               "command) flags execute an arbitrary command via wildcard",
               "GTFOBins: zip wildcard"),
    "7z":     ("touch -- '-so' '-sanything'  # inject an interesting 7z flag "
               "via a crafted filename",
               "GTFOBins: 7z wildcard"),
}


def _extract_wildcard_dir(line):
    """
    Best-effort: pull out the directory the wildcard is expanding in, so we
    can check if it's actually writable (the real precondition for this
    technique, not just command+wildcard co-occurrence).
    Handles two common patterns:
      1. 'cd /some/dir && tar czf x.tgz *'      -> /some/dir
      2. 'tar czf x.tgz /some/dir/*'            -> /some/dir
    Falls back to None if neither pattern matches (confidence stays lower).
    """
    cd_match = re.search(r"cd\s+([^\s;&]+)", line)
    if cd_match:
        return cd_match.group(1)

    path_wildcard = re.search(r"([/\w.\-]+)/\*", line)
    if path_wildcard:
        return path_wildcard.group(1)

    return None


def check_cron():
    """
    Reads /etc/crontab + /etc/cron.d/* -> for each job, checks if the
    target script is writable by us, or if the command uses a wildcard
    against a command with a known GTFOBins wildcard payload (tar, rsync,
    chown, chmod, zip, 7z). When the target directory can be identified,
    also checks if it's writable by us - if so, confidence is upgraded
    from 'likely' to 'confirmed' since the actual precondition is met,
    not just the command pattern.
    """
    findings = []
    result = run("cat /etc/crontab /etc/cron.d/* 2>/dev/null")
    if not result.stdout:
        return findings

    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        if "*" in line:
            for cmd, (hint, ref) in _WILDCARD_CMDS.items():
                if re.search(rf"\b{cmd}\b", line):
                    target_dir = _extract_wildcard_dir(line)
                    if target_dir and os.path.isdir(target_dir) and _writable_by_us(target_dir):
                        confidence = "confirmed"
                        exploit_hint = f"cd {target_dir} && {hint}"
                    else:
                        confidence = "likely"
                        exploit_hint = f"{hint} (couldn't confirm the target dir is writable - check manually)"
                    findings.append(Finding(
                        technique="Cron wildcard injection",
                        target=line,
                        severity="high" if confidence == "likely" else "critical",
                        confidence=confidence,
                        detected_via=f"checking cron jobs for wildcard injection ({cmd})",
                        reference=ref,
                        exploit_hint=exploit_hint,
                        remediation=f"use '{cmd} -- *' or an absolute glob path in the "
                                    f"cron job to prevent argument injection, and avoid "
                                    f"running {cmd} against world/group-writable directories",
                        source_check="cron",
                    ))

        # writable script/binary target
        tokens = line.split()
        for tok in tokens:
            if tok.startswith("/") and (tok.endswith(".sh") or tok.endswith(".py") or "/" in tok):
                if os.path.isfile(tok) and _writable_by_us(tok):
                    findings.append(Finding(
                        technique="Writable cron target",
                        target=tok,
                        severity="critical",
                        confidence="confirmed",
                        detected_via="checking cron job targets for write access",
                        exploit_hint=f"edit {tok} to add your payload, wait for cron to trigger it",
                        remediation=f"tighten permissions on {tok} (chmod 750, chown root:root) "
                                    f"so only root can write to files root's cron executes",
                        source_check="cron",
                    ))
    return findings
