"""Command-line interface for docker-compose-doctor."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .rules import audit_file, render_markdown, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="docker-compose-doctor",
        description="Audit docker-compose.yml files for security, reliability, and production best practices.",
    )
    p.add_argument(
        "file",
        nargs="?",
        default="docker-compose.yml",
        help="Path to docker-compose.yml (default: docker-compose.yml)",
    )
    p.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output report format (default: text)",
    )
    p.add_argument(
        "--strict",
        action="store_true",
        help="Return non-zero exit code on WARNINGs as well as ERRORs",
    )
    p.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Fail with exit code 2 if health score falls below this threshold (0-100)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = Path(args.file)
    if not target.is_file():
        print(f"error: compose file not found: {target}", file=sys.stderr)
        return 1

    try:
        report = audit_file(target)
    except Exception as exc:
        print(f"error: failed to parse {target}: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        sys.stdout.write(json.dumps(report.to_dict(), indent=2) + "\n")
    elif args.format == "markdown":
        sys.stdout.write(render_markdown(report))
    else:
        sys.stdout.write(render_text(report))

    if args.min_score is not None and report.score < args.min_score:
        return 2
    if report.error_count > 0:
        return 2
    if args.strict and report.warning_count > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
