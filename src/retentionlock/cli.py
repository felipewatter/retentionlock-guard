"""CLI. Exit 0 pass, 1 policy violation, 2 invalid evidence or I/O."""
import argparse
from datetime import datetime, timezone
import json
import sys

from . import __version__
from .core import InputError, RULES, SEVERITY, audit, compare, load, policy, snapshot, timestamp


def sarif(findings):
    levels = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "RetentionLock Guard", "version": __version__,
                       "rules": [{"id": rid, "shortDescription": {"text": message},
                                  "defaultConfiguration": {"level": levels[sev]}}
                                 for rid, (sev, message) in RULES.items()]}},
                      "results": [{"ruleId": f.rule, "level": levels[RULES[f.rule][0]],
                                   "message": {"text": RULES[f.rule][1]},
                                   "properties": {"subject": list(f.subject), "severity": RULES[f.rule][0]}}
                                  for f in sorted(findings)]}]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline fixed-retention recovery resilience auditor")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("audit", "compare"):
        p = sub.add_parser(name)
        p.add_argument("--policy", required=True)
        p.add_argument("--snapshot", required=True)
        if name == "compare":
            p.add_argument("--baseline", required=True)
        p.add_argument("--as-of", help="Trusted UTC evaluation instant, YYYY-MM-DDTHH:MM:SSZ; default current UTC")
        p.add_argument("--format", choices=("json", "sarif"), default="json")
        p.add_argument("--fail-on", choices=tuple(SEVERITY), default="high")
    args = parser.parse_args(argv)
    try:
        now = timestamp(args.as_of) if args.as_of else datetime.now(timezone.utc).replace(microsecond=0)
        p = policy(load(args.policy))
        s = snapshot(load(args.snapshot))
        delta = None
        if args.command == "compare":
            findings, capacity, delta = compare(p, snapshot(load(args.baseline)), s, now)
        else:
            findings, capacity = audit(p, s, now)
        failure = any(SEVERITY[RULES[f.rule][0]] >= SEVERITY[args.fail_on] for f in findings)
        if args.format == "sarif":
            result = sarif(findings)
        else:
            result = {"schema": 1, "as_of": now.isoformat(), "status": "fail" if failure else "pass",
                      "capacity": capacity, "findings": [f.record() for f in sorted(findings)]}
            if delta is not None:
                result["delta"] = {k: [f.record() for f in sorted(v)] for k, v in delta.items()}
        print(json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2))
        return int(failure)
    except (InputError, OSError, OverflowError) as e:
        print(f"Invalid input or I/O: {e}" if isinstance(e, InputError) else "Input/output or date-range error", file=sys.stderr)
        return 2
