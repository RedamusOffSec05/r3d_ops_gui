"""
Example R3D_OPS plugin — logs every event to a local file.
Copy this file and rename it to add your own plugin.
"""
from pathlib import Path
from datetime import datetime

_LOG = Path("r3d_reports") / "plugin_example.log"


def register():
    return {
        "name":        "example_logger",
        "version":     "1.0",
        "description": "Logs scan events to r3d_reports/plugin_example.log",
        "author":      "r3d_ops",
    }


def _write(msg: str):
    _LOG.parent.mkdir(exist_ok=True)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"[{ts}] {msg}\n")


def pre_scan(target: str, config: dict):
    _write(f"pre_scan  target={target}")


def post_scan(target: str, findings: list):
    _write(f"post_scan target={target} findings={len(findings)}")


def pre_exploit(target: str, service: dict):
    _write(f"pre_exploit target={target} service={service.get('service','?')}")


def post_exploit(target: str, result: dict):
    status = "pwned" if result.get("success") else "failed"
    _write(f"post_exploit target={target} service={result.get('service','?')} status={status}")


def new_finding(finding: dict):
    _write(f"new_finding id={finding.get('id','?')} sev={finding.get('severity','?')}")


def new_credential(cred: dict):
    _write(f"new_credential user={cred.get('username','?')}")


def new_shell(shell_info: dict):
    _write(f"new_shell addr={shell_info.get('addr','?')}")
