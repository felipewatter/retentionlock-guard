"""Strict snapshot model and deterministic, conservative resilience rules."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re

MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 10000
SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
RULES = {
    "RL001": ("high", "Inventory is incomplete"),
    "RL002": ("critical", "Inventory is stale or dated in the future"),
    "RL003": ("critical", "Required bucket is missing"),
    "RL004": ("critical", "Object Lock or versioning is not enabled"),
    "RL005": ("high", "Default retention violates policy"),
    "RL006": ("critical", "Required recovery object has no eligible copy"),
    "RL007": ("high", "Content digest differs from trusted manifest"),
    "RL008": ("high", "Version lacks fixed compliance retention through horizon"),
    "RL009": ("high", "Encryption key evidence is missing or unsafe"),
    "RL010": ("high", "Copy is outside approved buckets"),
    "RL011": ("medium", "Latest version is a delete marker"),
    "RL012": ("high", "Insufficient independent account and region copies"),
    "RL013": ("high", "Governance bypass exposure declared or unknown"),
    "RL014": ("high", "Event hold is present or unknown; unsupported semantics"),
    "RL015": ("high", "Evidence for required object is absent"),
    "RL016": ("high", "Previously observed protected version is missing"),
    "RL017": ("critical", "Observed fixed compliance retention weakened before expiry"),
    "RL018": ("high", "Independent recovery capacity decreased"),
    "RL019": ("high", "Bucket default retention weakened"),
    "RL020": ("high", "Snapshots are out of chronological order"),
    "RL021": ("high", "Eligible replicas share a KMS key across domains"),
}


class InputError(ValueError):
    """Invalid or unsupported evidence."""


def pairs(items):
    result = {}
    for k, v in items:
        if k in result:
            raise InputError("duplicate JSON member")
        result[k] = v
    return result


def invalid_constant(_):
    raise InputError("non-finite JSON number")


def load(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise InputError("input exceeds byte limit")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=invalid_constant)
        stack = [(data, 0)]
        while stack:
            item, depth = stack.pop()
            if depth > 32:
                raise InputError("JSON nesting exceeds limit")
            if isinstance(item, dict):
                stack.extend((v, depth + 1) for v in item.values())
            elif isinstance(item, list):
                stack.extend((v, depth + 1) for v in item)
        return data
    except (UnicodeError, ValueError, RecursionError) as e:
        raise InputError("invalid JSON input") from e


def obj(value, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise InputError("unexpected or missing object fields")
    return value


def rows(value):
    if type(value) is not list or len(value) > MAX_ROWS:
        raise InputError("expected bounded array")
    return value


def ident(value):
    # Normalized opaque identifiers only; never expose raw object keys.
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value):
        raise InputError("invalid normalized identifier")
    return value


def digest(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise InputError("invalid SHA-256 digest")
    return value


def boolean(value):
    if type(value) is not bool:
        raise InputError("expected boolean")
    return value


def integer(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise InputError("integer outside allowed range")
    return value


def choice(value, options):
    if type(value) is not str or value not in options:
        raise InputError("unsupported enum")
    return value


def timestamp(value):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", value):
        raise InputError("timestamp must be UTC with second precision")
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as e:
        raise InputError("invalid timestamp") from e
    if not 2000 <= t.year <= 9900:
        raise InputError("timestamp year outside bounds")
    return t


def index(seq, key):
    out = {}
    for item in seq:
        k = key(item)
        if k in out:
            raise InputError("duplicate entity identity")
        out[k] = item
    return out


def schema_version(d):
    if type(d["schema"]) is not int or d["schema"] != 1:
        raise InputError("unsupported schema version")


def policy(raw):
    d = obj(raw, "schema required_buckets objects min_copies horizon_days max_age_hours")
    schema_version(d)
    buckets = [ident(x) for x in rows(d["required_buckets"])]
    if not buckets or len(set(buckets)) != len(buckets):
        raise InputError("required buckets must be nonempty and unique")
    objects = []
    for x in rows(d["objects"]):
        obj(x, "id sha256")
        objects.append((ident(x["id"]), digest(x["sha256"])))
    if not objects:
        raise InputError("trusted manifest must contain objects")
    return {"buckets": set(buckets), "objects": {k: v[1] for k, v in index(objects, lambda x: x[0]).items()},
            "min_copies": integer(d["min_copies"], 1, 100),
            "horizon": timedelta(days=integer(d["horizon_days"], 1, 3650)),
            "max_age": timedelta(hours=integer(d["max_age_hours"], 1, 8760))}


def snapshot(raw):
    d = obj(raw, "schema collected_at complete buckets keys versions")
    schema_version(d)
    bs, ks, vs = [], [], []
    for x in rows(d["buckets"]):
        obj(x, "id account region lock_enabled versioning default_mode default_days bypass")
        b = {k: ident(x[k]) for k in ("id", "account", "region")}
        b.update(lock_enabled=boolean(x["lock_enabled"]),
                 versioning=choice(x["versioning"], ("enabled", "suspended", "unknown")),
                 default_mode=choice(x["default_mode"], ("COMPLIANCE", "GOVERNANCE", "NONE", "UNKNOWN")),
                 default_days=integer(x["default_days"], 0, 36500),
                 bypass=choice(x["bypass"], ("present", "absent", "unknown")))
        if (b["default_mode"] in ("NONE", "UNKNOWN")) != (b["default_days"] == 0):
            raise InputError("inconsistent default retention")
        bs.append(b)
    for x in rows(d["keys"]):
        obj(x, "id state deletion_at")
        k = {"id": ident(x["id"]), "state": choice(x["state"], ("enabled", "disabled", "pending_deletion", "unknown")),
             "deletion_at": None if x["deletion_at"] is None else timestamp(x["deletion_at"])}
        if (k["state"] == "pending_deletion") != (k["deletion_at"] is not None):
            raise InputError("inconsistent key deletion evidence")
        ks.append(k)
    bi, ki = index(bs, lambda x: x["id"]), index(ks, lambda x: x["id"])
    latest = set()
    for x in rows(d["versions"]):
        obj(x, "object_id bucket version_id latest delete_marker sha256 mode retain_until legal_hold event_hold encryption key_id")
        v = {k: ident(x[k]) for k in ("object_id", "bucket", "version_id")}
        v.update(latest=boolean(x["latest"]), delete_marker=boolean(x["delete_marker"]),
                 sha256=None if x["sha256"] is None else digest(x["sha256"]),
                 mode=choice(x["mode"], ("COMPLIANCE", "GOVERNANCE", "NONE", "UNKNOWN")),
                 retain_until=None if x["retain_until"] is None else timestamp(x["retain_until"]),
                 legal_hold=choice(x["legal_hold"], ("on", "off", "unknown")),
                 event_hold=choice(x["event_hold"], ("on", "off", "unknown")),
                 encryption=choice(x["encryption"], ("SSE-S3", "SSE-KMS", "UNKNOWN", "NONE")),
                 key_id=None if x["key_id"] is None else ident(x["key_id"]))
        if v["bucket"] not in bi:
            raise InputError("version references missing bucket")
        if (v["mode"] in ("COMPLIANCE", "GOVERNANCE")) != (v["retain_until"] is not None):
            raise InputError("inconsistent fixed retention")
        if (v["encryption"] == "SSE-KMS") != (v["key_id"] is not None):
            raise InputError("inconsistent encryption evidence")
        if v["delete_marker"]:
            if (v["sha256"] is not None or v["mode"] != "NONE" or v["encryption"] != "NONE"
                    or v["legal_hold"] != "off" or v["event_hold"] != "off"):
                raise InputError("inconsistent delete marker")
        elif v["sha256"] is None:
            raise InputError("data version requires a digest")
        lk = (v["bucket"], v["object_id"])
        if v["latest"]:
            if lk in latest:
                raise InputError("multiple latest versions")
            latest.add(lk)
        vs.append(v)
    vi = index(vs, version_key)
    if boolean(d["complete"]) and latest != {(v["bucket"], v["object_id"]) for v in vs}:
        raise InputError("complete inventory must identify latest versions")
    return {"collected_at": timestamp(d["collected_at"]), "complete": d["complete"],
            "buckets": bi, "keys": ki, "versions": vi}


def version_key(v):
    return (v["bucket"], v["object_id"], v["version_id"])


@dataclass(frozen=True, order=True)
class Finding:
    rule: str
    subject: tuple[str, ...]

    def record(self):
        severity, message = RULES[self.rule]
        return {**asdict(self), "severity": severity, "message": message}


def matching(edges):
    """Maximum cardinality matching: distinct accounts AND distinct regions.

    Iterative augmenting paths avoid recursion limits. Only actual eligible
    account/region pairs are edges, never a Cartesian product.
    """
    graph = {}
    for account, region in sorted(set(edges)):
        graph.setdefault(account, []).append(region)
    right = {}
    for start in graph:
        queue, seen, parent = [start], {start}, {}
        end = None
        for account in queue:
            for region in graph[account]:
                if region in parent:
                    continue
                parent[region] = account
                if region not in right:
                    end = region
                    break
                nxt = right[region]
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
            if end is not None:
                break
        if end is None:
            continue
        left = {a: r for r, a in right.items()}
        while end is not None:
            a = parent[end]
            right[end] = a
            end = left.get(a)
    return sorted((a, r) for r, a in right.items())


def audit(p, s, now):
    findings = set()
    def add(rule, *subject):
        findings.add(Finding(rule, tuple(subject)))
    horizon = now + p["horizon"]
    trusted = s["complete"] and timedelta(0) <= now - s["collected_at"] <= p["max_age"]
    if not s["complete"]:
        add("RL001", "inventory")
    if not timedelta(0) <= now - s["collected_at"] <= p["max_age"]:
        add("RL002", "inventory")
    for bid in sorted(p["buckets"]):
        b = s["buckets"].get(bid)
        if b is None:
            add("RL003", bid)
            continue
        if not b["lock_enabled"] or b["versioning"] != "enabled":
            add("RL004", bid)
        if b["default_mode"] != "COMPLIANCE" or b["default_days"] < p["horizon"].days:
            add("RL005", bid)
        if b["bypass"] != "absent":
            add("RL013", bid)
    edges = {oid: set() for oid in p["objects"]}
    candidates = []
    key_domains = {}
    observed = set()
    for key, v in sorted(s["versions"].items()):
        oid = v["object_id"]
        if oid not in p["objects"]:
            continue
        observed.add(oid)
        if v["delete_marker"]:
            if v["latest"]:
                add("RL011", *key)
            continue
        b = s["buckets"][v["bucket"]]
        good = trusted and b["lock_enabled"] and b["versioning"] == "enabled"
        if v["bucket"] not in p["buckets"]:
            add("RL010", *key)
            good = False
        if v["sha256"] != p["objects"][oid]:
            add("RL007", *key)
            good = False
        if v["mode"] != "COMPLIANCE" or v["retain_until"] < horizon:
            add("RL008", *key)
            good = False
        if v["event_hold"] != "off":
            add("RL014", *key)
            good = False
        # Legal hold is deliberately not a substitute for fixed retention.
        k = s["keys"].get(v["key_id"])
        if v["encryption"] != "SSE-S3" and not (v["encryption"] == "SSE-KMS" and k and k["state"] == "enabled"):
            add("RL009", *key)
            good = False
        if good:
            domain = (b["account"], b["region"])
            kid = v["key_id"]
            candidates.append((oid, key, domain, kid))
            if kid is not None:
                key_domains.setdefault(kid, set()).add(domain)
    for oid, key, domain, kid in candidates:
        if kid is not None and len(key_domains[kid]) > 1:
            add("RL021", *key)
        else:
            edges[oid].add(domain)
    capacity = {}
    for oid, pairs_ in sorted(edges.items()):
        if oid not in observed:
            add("RL015", oid)
        witnesses = matching(pairs_)
        capacity[oid] = {"count": len(witnesses), "witnesses": witnesses}
        if not witnesses:
            add("RL006", oid)
        if len(witnesses) < p["min_copies"]:
            add("RL012", oid)
    return findings, capacity


def compare(p, before, after, now):
    old, old_capacity = audit(p, before, now)
    new, capacity = audit(p, after, now)
    extra = set()
    def add(rule, *subject):
        extra.add(Finding(rule, tuple(subject)))
    if before["collected_at"] > after["collected_at"]:
        add("RL020", "inventory")
    for key, v in before["versions"].items():
        if (v["object_id"] not in p["objects"] or v["delete_marker"] or v["mode"] != "COMPLIANCE"
                or v["event_hold"] != "off" or v["retain_until"] <= now):
            continue
        cur = after["versions"].get(key)
        if cur is None:
            add("RL016", *key)
        elif cur["mode"] != "COMPLIANCE" or cur["retain_until"] < v["retain_until"] or cur["sha256"] != v["sha256"]:
            add("RL017", *key)
    for bid in p["buckets"]:
        b, a = before["buckets"].get(bid), after["buckets"].get(bid)
        if b and a and b["default_mode"] == "COMPLIANCE" and (a["default_mode"] != "COMPLIANCE" or a["default_days"] < b["default_days"]):
            add("RL019", bid)
    for oid in capacity:
        if capacity[oid]["count"] < old_capacity[oid]["count"]:
            add("RL018", oid)
    return new | extra, capacity, {"new": new - old | extra, "persistent": new & old, "resolved": old - new}
