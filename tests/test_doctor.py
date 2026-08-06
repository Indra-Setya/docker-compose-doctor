"""Unit tests for docker-compose-doctor audit rules and CLI."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from docker_compose_doctor.cli import main
from docker_compose_doctor.rules import audit_compose, audit_file, render_markdown, render_text


CLEAN_COMPOSE = {
    "services": {
        "web": {
            "image": "nginx:1.27.2-alpine",
            "restart": "unless-stopped",
            "user": "101:101",
            "mem_limit": "256m",
            "ports": ["8080:80"],
            "environment": ["API_TOKEN=${API_TOKEN}"],
            "healthcheck": {"test": ["CMD", "curl", "-f", "http://localhost"]},
        },
        "postgres": {
            "image": "postgres:16.4-alpine",
            "restart": "unless-stopped",
            "mem_limit": "512m",
            "ports": ["127.0.0.1:5432:5432"],
            "environment": {"POSTGRES_PASSWORD": "${POSTGRES_PASSWORD}"},
            "healthcheck": {"test": ["CMD-SHELL", "pg_isready"]},
        },
    }
}

RISKY_COMPOSE = {
    "services": {
        "app": {
            "image": "myapp:latest",
            "privileged": True,
            "network_mode": "host",
            "user": "root",
            "volumes": ["/var/run/docker.sock:/var/run/docker.sock"],
            "environment": {"DB_PASSWORD": "plain-text-password"},
            "ports": ["5432:5432"],
        }
    }
}


class TestDockerComposeDoctor(unittest.TestCase):
    def test_clean_compose_scores_100(self) -> None:
        report = audit_compose(CLEAN_COMPOSE)
        self.assertEqual(report.services_checked, 2)
        self.assertEqual(len(report.findings), 0)
        self.assertEqual(report.score, 100)
        self.assertIn("All checks passed", render_text(report))

    def test_risky_compose_flags_all_rules(self) -> None:
        report = audit_compose(RISKY_COMPOSE)
        rule_ids = {f.rule_id for f in report.findings}
        for expected in ("DC001", "DC002", "DC003", "DC004", "DC005", "DC006", "DC007", "DC008", "DC009", "DC010"):
            self.assertIn(expected, rule_ids)
        self.assertEqual(report.error_count, 4)
        self.assertLess(report.score, 30)

        md = render_markdown(report)
        self.assertIn("| **ERROR** | `DC002` |", md)

    def test_cli_json_and_exit_code(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "examples" / "docker-compose.sample.yml"
        report = audit_file(sample)
        self.assertGreater(report.error_count, 0)

        with tempfile.TemporaryDirectory() as tmp:
            clean_path = Path(tmp) / "docker-compose.clean.yml"
            clean_path.write_text(
                "services:\n"
                "  redis:\n"
                "    image: redis:7.4-alpine\n"
                "    restart: unless-stopped\n"
                "    mem_limit: 128m\n"
                "    ports:\n"
                "      - '127.0.0.1:6379:6379'\n"
                "    healthcheck:\n"
                "      test: ['CMD', 'redis-cli', 'ping']\n",
                encoding="utf-8",
            )
            self.assertEqual(main([str(clean_path), "--format", "json", "--strict"]), 0)
            self.assertEqual(main([str(sample), "--format", "json"]), 2)

            payload = json.loads(json.dumps(report.to_dict()))
            self.assertEqual(payload["services_checked"], 2)


if __name__ == "__main__":
    unittest.main()
