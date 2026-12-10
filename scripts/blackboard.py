#!/usr/bin/env python3
"""blackboard.py - maintain and reason over the engagement blackboard.

The blackboard (engagement-blackboard.json) is parvsec's shared, live reasoning
state for one engagement: the attack surface, captured-artifact REFERENCES (never
raw secrets), verified primitives with the capabilities they GRANT and REQUIRE,
open hypotheses, and composed chains.

The point of the structure is `compose`: forward-chain from entry primitives
(those whose requirements are already met) through primitives whose `requires` are
satisfied by capabilities earlier primitives `grant`. A primitive reached through
one or more predecessors is a multi-step attack CHAIN - which is how isolated
findings become the advanced chains parvsec is meant to find (e.g. an SSRF that
grants `internal-http-egress` feeding an admin endpoint that requires it).

Subcommands:
    init FILE --engagement NAME [--lane code|blackbox|ctf|hybrid]
    init-multi FILE --engagement NAME --service id:path --service id:path [...]
                    [--lane code|blackbox|ctf|hybrid]
    add-primitive FILE --id ID --class C --summary S [--grants a,b] [--requires c,d]
                       [--verified] [--confidence high|medium|low|lead] [--evidence REF]
                       [--service-id SVC]
    add-hypothesis FILE --id ID --statement S [--class C] [--confidence ...] [--next-action A]
    validate FILE [--schema PATH]
    compose FILE [--write] [--include-leads]

`compose` prints candidate chains; with --write it persists them as
`auto_composed` chains (deduped against existing chains).
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_DEFAULT = Path(__file__).resolve().parent.parent / "schemas" / "engagement-blackboard.schema.json"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        # Auto-init with sensible defaults instead of crashing
        print(f"blackboard: auto-initialising {path}", file=sys.stderr)
        bb = {
            "engagement": path.stem,
            "lane": "ctf",
            "updated": _now(),
            "endpoints": [],
            "artifacts": [],
            "primitives": [],
            "hypotheses": [],
            "chains": [],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(bb, indent=2) + "\n", encoding="utf-8")
        return bb
    except json.JSONDecodeError as e:
        print(f"blackboard: corrupt JSON in {path}: {e}", file=sys.stderr)
        sys.exit(1)


def _save(path: Path, bb: dict) -> None:
    bb["updated"] = _now()
    path.write_text(json.dumps(bb, indent=2) + "\n", encoding="utf-8")


def _csv(v: str | None) -> list[str]:
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def cmd_init(a) -> int:
    bb = {
        "engagement": a.engagement,
        "lane": a.lane,
        "updated": _now(),
        "endpoints": [],
        "artifacts": [],
        "primitives": [],
        "hypotheses": [],
        "chains": [],
    }
    Path(a.file).write_text(json.dumps(bb, indent=2) + "\n", encoding="utf-8")
    print(f"blackboard: initialised {a.file} for engagement '{a.engagement}'")
    return 0


def cmd_init_multi(a) -> int:
    services = []
    for entry in (a.service or []):
        parts = entry.split(":", 1)
        if len(parts) != 2:
            print(f"blackboard: invalid --service format '{entry}'; expected 'id:repo_path'", file=sys.stderr)
            return 1
        services.append({"service_id": parts[0], "repo_path": parts[1]})
    if len(services) < 2:
        print("blackboard: init-multi requires at least 2 --service entries", file=sys.stderr)
        return 1
    bb = {
        "engagement": a.engagement,
        "lane": a.lane,
        "updated": _now(),
        "services": services,
        "endpoints": [],
        "artifacts": [],
        "primitives": [],
        "hypotheses": [],
        "chains": [],
    }
    Path(a.file).write_text(json.dumps(bb, indent=2) + "\n", encoding="utf-8")
    svc_ids = [s["service_id"] for s in services]
    print(f"blackboard: initialised multi-service {a.file} for engagement '{a.engagement}' "
          f"with services: {', '.join(svc_ids)}")
    return 0


def cmd_add_primitive(a) -> int:
    path = Path(a.file)
    bb = _load(path)
    prim = {
        "id": a.id,
        "class": getattr(a, "class"),
        "summary": a.summary,
        "grants": _csv(a.grants),
        "requires": _csv(a.requires),
        "evidence_ref": a.evidence or "",
        "verified": bool(a.verified),
        "confidence": a.confidence,
    }
    if getattr(a, "service_id", None):
        prim["service_id"] = a.service_id
    prims = bb.setdefault("primitives", [])
    for i, p in enumerate(prims):
        if p.get("id") == a.id:
            prims[i] = prim
            _save(path, bb)
            print(f"blackboard: updated primitive {a.id}")
            return 0
    prims.append(prim)
    _save(path, bb)
    print(f"blackboard: added primitive {a.id} (grants={prim['grants']} requires={prim['requires']})")
    return 0


def cmd_add_hypothesis(a) -> int:
    path = Path(a.file)
    bb = _load(path)
    hyp = {
        "id": a.id,
        "statement": a.statement,
        "class": getattr(a, "class") or "",
        "confidence": a.confidence,
        "next_action": a.next_action or "",
        "status": "open",
    }
    hyps = bb.setdefault("hypotheses", [])
    for i, h in enumerate(hyps):
        if h.get("id") == a.id:
            hyps[i] = hyp
            _save(path, bb)
            print(f"blackboard: updated hypothesis {a.id}")
            return 0
    hyps.append(hyp)
    _save(path, bb)
    print(f"blackboard: added hypothesis {a.id}")
    return 0


def cmd_validate(a) -> int:
    path = Path(a.file)
    try:
        bb = _load(path)
    except Exception as exc:
        print(f"blackboard: unparseable json: {exc}", file=sys.stderr)
        return 2
    try:
        import jsonschema
    except ImportError:
        # structural fallback: required top-level keys present
        for k in ("engagement", "primitives", "hypotheses", "chains"):
            if k not in bb:
                print(f"blackboard: missing required key `{k}` (jsonschema not installed)", file=sys.stderr)
                return 1
        print("blackboard: valid (structural check; jsonschema not installed)")
        return 0
    schema = json.loads(Path(a.schema or SCHEMA_DEFAULT).read_text(encoding="utf-8"))
    try:
        jsonschema.validate(bb, schema)
    except jsonschema.ValidationError as exc:
        print(f"blackboard: schema-invalid: {exc.message} (at {'/'.join(map(str, exc.path))})", file=sys.stderr)
        return 1
    print(f"blackboard: valid ({len(bb.get('primitives', []))} primitives, {len(bb.get('chains', []))} chains)")
    return 0


def compose(bb: dict, include_leads: bool = False) -> list[dict]:
    """Forward-chain primitives: a primitive is reachable when every capability in
    its `requires` is granted by an already-reachable primitive (or it requires
    nothing). Returns chains (path length >= 2) as ordered lists of primitive ids."""
    prims = [p for p in bb.get("primitives", [])
             if include_leads or p.get("verified") or p.get("confidence") in (None, "high", "medium")]
    by_id = {p["id"]: p for p in prims}
    held: set[str] = set()          # capabilities we currently hold
    path: dict[str, list[str]] = {}  # prim_id -> shortest predecessor path incl self
    changed = True
    while changed:
        changed = False
        for p in prims:
            pid = p["id"]
            if pid in path:
                continue
            reqs = set(p.get("requires", []))
            if reqs <= held:
                # predecessors: reachable primitives granting any required cap
                preds = [q["id"] for q in prims
                         if q["id"] in path and (set(q.get("grants", [])) & reqs)]
                if preds:
                    best = min((path[q] for q in preds), key=len)
                    path[pid] = best + [pid]
                else:
                    path[pid] = [pid]  # entry primitive (no unmet requirement)
                held |= set(p.get("grants", []))
                changed = True
    chains = []
    for pid, steps in path.items():
        if len(steps) >= 2:
            impact = by_id[steps[-1]].get("summary", "")
            chains.append({
                "id": "CHAIN-" + "-".join(steps),
                "steps": steps,
                "impact": impact,
                "verified": all(by_id[s].get("verified") for s in steps),
                "auto_composed": True,
                "services_involved": sorted({by_id[s].get("service_id", "") for s in steps} - {""}),
                "cross_service": len({by_id[s].get("service_id", "") for s in steps} - {""}) > 1,
            })
    chains.sort(key=lambda c: (-len(c["steps"]), c["id"]))
    return chains


def cmd_compose(a) -> int:
    path = Path(a.file)
    bb = _load(path)
    chains = compose(bb, include_leads=a.include_leads)
    if not chains:
        print("blackboard: no multi-step chains composable yet "
              f"({len(bb.get('primitives', []))} primitives; add grants/requires tags)")
        return 0
    print(f"blackboard: {len(chains)} candidate chain(s):")
    for c in chains:
        mark = "verified" if c["verified"] else "unverified"
        print(f"  {' -> '.join(c['steps'])}  [{mark}]  impact: {c['impact'][:80]}")
    if a.write:
        existing = {tuple(c.get("steps", [])) for c in bb.get("chains", [])}
        added = 0
        for c in chains:
            if tuple(c["steps"]) not in existing:
                bb.setdefault("chains", []).append(c)
                added += 1
        _save(path, bb)
        print(f"blackboard: wrote {added} new auto-composed chain(s) to {a.file}")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="blackboard.py")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init"); p.add_argument("file")
    p.add_argument("--engagement", required=True); p.add_argument("--lane", default="blackbox")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("init-multi"); p.add_argument("file")
    p.add_argument("--engagement", required=True); p.add_argument("--lane", default="hybrid")
    p.add_argument("--service", action="append", required=True,
                   help="service_id:repo_path (at least 2 required)")
    p.set_defaults(func=cmd_init_multi)

    p = sub.add_parser("add-primitive"); p.add_argument("file")
    p.add_argument("--id", required=True); p.add_argument("--class", dest="class", required=True)
    p.add_argument("--summary", required=True); p.add_argument("--grants", default="")
    p.add_argument("--requires", default=""); p.add_argument("--verified", action="store_true")
    p.add_argument("--confidence", default="medium"); p.add_argument("--evidence", default="")
    p.add_argument("--service-id", dest="service_id", default="",
                   help="service this primitive belongs to (for cross-service analysis)")
    p.set_defaults(func=cmd_add_primitive)

    p = sub.add_parser("add-hypothesis"); p.add_argument("file")
    p.add_argument("--id", required=True); p.add_argument("--statement", required=True)
    p.add_argument("--class", dest="class", default=""); p.add_argument("--confidence", default="lead")
    p.add_argument("--next-action", dest="next_action", default="")
    p.set_defaults(func=cmd_add_hypothesis)

    p = sub.add_parser("validate"); p.add_argument("file"); p.add_argument("--schema", default="")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("compose"); p.add_argument("file")
    p.add_argument("--write", action="store_true"); p.add_argument("--include-leads", action="store_true")
    p.set_defaults(func=cmd_compose)

    a = ap.parse_args(argv[1:])
    return a.func(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
