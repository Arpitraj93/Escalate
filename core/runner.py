import subprocess
from dataclasses import dataclass


@dataclass
class CmdResult:
    command: str
    stdout: str
    stderr: str
    exit_code: int
    ok: bool


def run(command, shell=True, timeout=15):
    """
    Runs a single command and returns a structured CmdResult.
    Never raises on non-zero exit - a failing command (e.g. 'sudo -l'
    with no rules) is still valid data, not an error to crash on.
    """
    try:
        proc = subprocess.run(
            command,
            shell=shell,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CmdResult(
            command=command,
            stdout=proc.stdout.strip(),
            stderr=proc.stderr.strip(),
            exit_code=proc.returncode,
            ok=proc.returncode == 0,
        )
    except subprocess.TimeoutExpired:
        return CmdResult(command=command, stdout="", stderr="timeout", exit_code=-1, ok=False)
    except Exception as e:
        return CmdResult(command=command, stdout="", stderr=str(e), exit_code=-1, ok=False)
