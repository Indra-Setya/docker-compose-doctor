"""Security, reliability, and best-practice audit rules for Docker Compose stacks."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

import yaml

SENSITIVE_DB_PORTS = {3306, 5432, 6379, 27017, 9200, 11211, 1433}
SECRET_KEY_RE = re.compile(r"(PASSWORD|PASSWD|SECRET|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|TOKEN)", re.I)
ENV_INTERPOLATION_RE = re.compile(r"^\$\{?[\w]+.*\}?$")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str  # ERROR | WARNING | INFO
    service: str
    message: str
    suggestion: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "service": self.service,
            "message": self.message,
            "suggestion": self.suggestion,
        }


@dataclass
class AuditReport:
    source: str
    services_checked: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "ERROR")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARNING")

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "INFO")

    @property
    def score(self) -> int:
        penalty = self.error_count * 20 + self.warning_count * 8 + self.info_count * 2
        return max(0, 100 - penalty)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "services_checked": self.services_checked,
            "score": self.score,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def _iter_env_pairs(env: Any) -> list[tuple[str, str | None]]:
    pairs: list[tuple[str, str | None]] = []
    if isinstance(env, dict):
        for k, v in env.items():
            pairs.append((str(k), None if v is None else str(v)))
    elif isinstance(env, list):
        for item in env:
            if not isinstance(item, str):
                continue
            if "=" in item:
                k, v = item.split("=", 1)
                pairs.append((k.strip(), v.strip()))
            else:
                pairs.append((item.strip(), None))
    return pairs


def _check_exposed_db_port(port_entry: Any) -> tuple[bool, str]:
    if isinstance(port_entry, dict):
        published = port_entry.get("published")
        host_ip = str(port_entry.get("host_ip") or "0.0.0.0")
        try:
            port_num = int(str(published).split("-")[0])
        except (TypeError, ValueError):
            return False, ""
        if port_num in SENSITIVE_DB_PORTS and host_ip not in {"127.0.0.1", "::1", "localhost"}:
            return True, f"{host_ip}:{port_num}"
        return False, ""

    raw = str(port_entry).strip().strip('"').strip("'")
    # Formats: "5432:5432", "0.0.0.0:5432:5432", "127.0.0.1:5432:5432"
    raw_no_proto = raw.split("/")[0]
    parts = raw_no_proto.split(":")
    host_ip = "0.0.0.0"
    if len(parts) == 3:
        host_ip, host_port_str = parts[0], parts[1]
    elif len(parts) == 2:
        host_port_str = parts[0]
    else:
        return False, ""

    if host_ip in {"127.0.0.1", "localhost", "::1"}:
        return False, ""

    try:
        container_port = int(parts[-1].split("-")[0])
        host_port = int(host_port_str.split("-")[0])
    except ValueError:
        return False, ""

    if container_port in SENSITIVE_DB_PORTS or host_port in SENSITIVE_DB_PORTS:
        return True, raw
    return False, ""


def audit_compose(data: dict[str, Any], source: str = "<memory>") -> AuditReport:
    services = data.get("services")
    if not isinstance(services, dict):
        return AuditReport(source=source, services_checked=0, findings=[])

    findings: list[Finding] = []

    for svc_name, cfg in services.items():
        if not isinstance(cfg, dict):
            continue

        # DC001: Image tag pinning
        image = cfg.get("image")
        if isinstance(image, str) and image.strip():
            img = image.strip()
            has_digest = "@sha256:" in img
            tag_part = img.split("/")[-1]
            if not has_digest and (":" not in tag_part or tag_part.endswith(":latest")):
                findings.append(
                    Finding(
                        rule_id="DC001",
                        severity="WARNING",
                        service=svc_name,
                        message=f"Image '{img}' uses an unpinned or ':latest' tag.",
                        suggestion="Pin an explicit version tag (e.g. postgres:16.4-alpine) or SHA256 digest.",
                    )
                )

        # DC002: Privileged container
        if cfg.get("privileged") is True:
            findings.append(
                Finding(
                    rule_id="DC002",
                    severity="ERROR",
                    service=svc_name,
                    message="Container runs with 'privileged: true'.",
                    suggestion="Drop privileged mode and grant only minimal Linux capabilities via 'cap_add'.",
                )
            )

        # DC003: Host namespace sharing
        for ns_key in ("network_mode", "pid", "ipc"):
            if str(cfg.get(ns_key, "")).strip().lower() == "host":
                findings.append(
                    Finding(
                        rule_id="DC003",
                        severity="ERROR",
                        service=svc_name,
                        message=f"Service shares host namespace via '{ns_key}: host'.",
                        suggestion=f"Remove '{ns_key}: host' and use an isolated Docker bridge network.",
                    )
                )

        # DC004: Docker socket mount
        for vol in cfg.get("volumes") or []:
            vol_str = vol.get("source", "") if isinstance(vol, dict) else str(vol)
            if "/var/run/docker.sock" in vol_str:
                findings.append(
                    Finding(
                        rule_id="DC004",
                        severity="ERROR",
                        service=svc_name,
                        message="Mounts host Docker daemon socket '/var/run/docker.sock'.",
                        suggestion="Avoid mounting docker.sock or mediate read-only access via a socket proxy.",
                    )
                )

        # DC005: Publicly exposed DB/cache port
        for port in cfg.get("ports") or []:
            exposed, spec = _check_exposed_db_port(port)
            if exposed:
                findings.append(
                    Finding(
                        rule_id="DC005",
                        severity="WARNING",
                        service=svc_name,
                        message=f"Sensitive datastore port '{spec}' is bound to all host interfaces (0.0.0.0).",
                        suggestion="Bind to loopback (e.g. '127.0.0.1:5432:5432') or keep internal on a private network.",
                    )
                )

        # DC006: Hardcoded secrets in environment
        for key, val in _iter_env_pairs(cfg.get("environment")):
            if not val or not SECRET_KEY_RE.search(key):
                continue
            if not ENV_INTERPOLATION_RE.match(val):
                findings.append(
                    Finding(
                        rule_id="DC006",
                        severity="ERROR",
                        service=svc_name,
                        message=f"Environment variable '{key}' appears to contain a hardcoded secret.",
                        suggestion=f"Use variable interpolation (${{{key}}}), 'env_file', or Docker secrets instead.",
                    )
                )

        # DC007: Restart policy
        restart = str(cfg.get("restart") or "").strip().lower()
        deploy_restart = (
            cfg.get("deploy", {}).get("restart_policy", {}).get("condition")
            if isinstance(cfg.get("deploy"), dict)
            else None
        )
        if not restart and not deploy_restart:
            findings.append(
                Finding(
                    rule_id="DC007",
                    severity="WARNING",
                    service=svc_name,
                    message="No restart policy configured.",
                    suggestion="Add 'restart: unless-stopped' for resilient production services.",
                )
            )

        # DC008: Healthcheck
        if "healthcheck" not in cfg:
            findings.append(
                Finding(
                    rule_id="DC008",
                    severity="INFO",
                    service=svc_name,
                    message="No healthcheck defined.",
                    suggestion="Define a 'healthcheck' block so orchestrators and 'depends_on' detect readiness.",
                )
            )

        # DC009: Resource limits
        has_mem = "mem_limit" in cfg or (
            isinstance(cfg.get("deploy"), dict)
            and isinstance(cfg["deploy"].get("resources"), dict)
            and isinstance(cfg["deploy"]["resources"].get("limits"), dict)
        )
        if not has_mem:
            findings.append(
                Finding(
                    rule_id="DC009",
                    severity="WARNING",
                    service=svc_name,
                    message="No memory/CPU resource limits configured.",
                    suggestion="Set 'mem_limit' or 'deploy.resources.limits' to prevent OOM neighbor impact.",
                )
            )

        # DC010: Explicit root user
        user_val = str(cfg.get("user") or "").strip().lower()
        if user_val in {"root", "0", "0:0"}:
            findings.append(
                Finding(
                    rule_id="DC010",
                    severity="INFO",
                    service=svc_name,
                    message=f"Service explicitly specifies root user ('user: {cfg.get('user')}').",
                    suggestion="Run the container as a dedicated non-root UID/GID.",
                )
            )

    return AuditReport(source=source, services_checked=len(services), findings=findings)


def audit_file(path: str | Path) -> AuditReport:
    file_path = Path(path)
    content = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    if not isinstance(content, dict):
        raise ValueError(f"Invalid Compose YAML root in {file_path}")
    return audit_compose(content, source=str(file_path))


def render_text(report: AuditReport) -> str:
    lines = [
        f"docker-compose-doctor — {report.source}",
        f"Services checked: {report.services_checked} | Score: {report.score}/100 "
        f"(Errors: {report.error_count}, Warnings: {report.warning_count}, Info: {report.info_count})",
        "",
    ]
    if not report.findings:
        lines.append("All checks passed! Your Compose configuration looks clean.")
        return "\n".join(lines) + "\n"

    for f in report.findings:
        lines.append(f"[{f.severity:<7}] {f.rule_id} ({f.service}): {f.message}")
        lines.append(f"          Fix: {f.suggestion}")
    return "\n".join(lines) + "\n"


def render_markdown(report: AuditReport) -> str:
    lines = [
        f"## Docker Compose Doctor Report (`{report.source}`)",
        "",
        f"- **Services checked:** {report.services_checked}",
        f"- **Health score:** **{report.score}/100**",
        f"- **Findings:** {report.error_count} errors, {report.warning_count} warnings, {report.info_count} info",
        "",
    ]
    if not report.findings:
        lines.append("No issues found.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Service | Issue | Recommendation |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for f in report.findings:
        lines.append(f"| **{f.severity}** | `{f.rule_id}` | `{f.service}` | {f.message} | {f.suggestion} |")
    return "\n".join(lines) + "\n"
