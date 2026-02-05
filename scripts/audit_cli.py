#!/usr/bin/env python3
"""
Audit CLI - Query and export audit records.

Usage:
    python scripts/audit_cli.py list --since 24h --tool wazuh_advanced_search
    python scripts/audit_cli.py show --audit-id <uuid>
    python scripts/audit_cli.py export --since 7d --format jsonl > audit.jsonl
    python scripts/audit_cli.py cleanup --dry-run
"""
# ruff: noqa: E402

import argparse
import json
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from app.audit_sqlite import AuditStore


def parse_duration(s: str) -> int:
    if s.endswith("h"):
        return int(s[:-1])
    if s.endswith("d"):
        return int(s[:-1]) * 24
    if s.endswith("w"):
        return int(s[:-1]) * 24 * 7
    return int(s)


def cmd_list(args):
    store = AuditStore()
    hours = parse_duration(args.since)
    runs = store.list_tool_runs(since_hours=hours, tool_name=args.tool, limit=args.limit)

    print(f"Found {len(runs)} tool runs in last {args.since}:\n")
    for run in runs:
        status = "✓" if not run.get("error") else "✗"
        print(
            f"{status} [{run['ts_start']}] {run['tool_name']} ({run.get('duration_ms', '?')}ms) - {run['audit_id']}"
        )


def cmd_show(args):
    store = AuditStore()
    run = store.get_tool_run(args.audit_id)
    if not run:
        print(f"Audit ID not found: {args.audit_id}")
        sys.exit(1)
    print(json.dumps(run, indent=2, default=str))


def cmd_export(args):
    store = AuditStore()
    hours = parse_duration(args.since)
    runs = store.list_tool_runs(since_hours=hours, limit=10000)
    for run in runs:
        full_run = store.get_tool_run(run["audit_id"])
        print(json.dumps(full_run, default=str))


def cmd_cleanup(args):
    store = AuditStore()
    if args.dry_run:
        print("Dry run - no records will be deleted")
        return
    deleted = store.cleanup_old_records()
    print(f"Deleted {deleted} old records")


def main():
    parser = argparse.ArgumentParser(description="Wazuh MCP Audit CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List recent tool runs")
    list_parser.add_argument("--since", default="24h", help="Time window (e.g., 24h, 7d)")
    list_parser.add_argument("--tool", help="Filter by tool name")
    list_parser.add_argument("--limit", type=int, default=100)

    show_parser = subparsers.add_parser("show", help="Show details for an audit ID")
    show_parser.add_argument("--audit-id", required=True)

    export_parser = subparsers.add_parser("export", help="Export audit records as JSONL")
    export_parser.add_argument("--since", default="7d")
    export_parser.add_argument("--format", choices=["jsonl"], default="jsonl")

    cleanup_parser = subparsers.add_parser("cleanup", help="Delete old records")
    cleanup_parser.add_argument("--dry-run", action="store_true")

    args = parser.parse_args()

    if args.command == "list":
        cmd_list(args)
    elif args.command == "show":
        cmd_show(args)
    elif args.command == "export":
        cmd_export(args)
    elif args.command == "cleanup":
        cmd_cleanup(args)


if __name__ == "__main__":
    main()
