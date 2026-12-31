"""CLI entrypoint for rag-tenant-acl-filter-verifier."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import TenantAclViolationError, verify_rag_retrieval


def _demo_payloads() -> List[Dict[str, Any]]:
    return [
        {
            "context": {
                "tenant_id": "acme-eu",
                "principal_id": "u-101",
                "roles": ["legal-read"],
                "clearance_level": "confidential",
            },
            "query_plan": {
                "top_k": 5,
                "filter": {"and": [{"tenant_id": "acme-eu"}, {"acl_roles": "legal-read"}]},
            },
            "chunks": [
                {"chunk_id": "c1", "tenant_id": "acme-eu", "acl_roles": ["legal-read"], "classification": "internal"},
            ],
        },
        {
            "context": {
                "tenant_id": "acme-eu",
                "principal_id": "u-101",
                "roles": ["legal-read"],
                "clearance_level": "internal",
            },
            "query_plan": {
                "top_k": 10,
                "filter": {"or": [{"tenant_id": "acme-eu"}, {"public": True}]},
            },
            "chunks": [
                {"chunk_id": "c2", "tenant_id": "rival-corp", "acl_roles": ["legal-read"], "classification": "internal"},
            ],
        },
    ]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rag-tenant-acl-filter-verifier",
        description="Verify RAG query-plan tenant predicates and filter cross-tenant chunks before generation.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in isolated and leaking RAG demos")
    parser.add_argument("--input", type=str, help="Path to JSON retrieval payload")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        reports = [verify_rag_retrieval(item).to_dict() for item in _demo_payloads()]
        if args.json:
            print(json.dumps({"demo": True, "reports": reports}, indent=2))
        else:
            for idx, r in enumerate(reports, start=1):
                print(
                    f"demo[{idx}] plan_valid={r['plan_valid']} leak_free={r['leak_free']} "
                    f"allowed={len(r['allowed_chunks'])} rejected={len(r['rejected_chunks'])}"
                )
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        report = verify_rag_retrieval(payload)
    except (OSError, json.JSONDecodeError, TenantAclViolationError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"safe={report.safe_for_generation} plan_valid={report.plan_valid} "
            f"allowed={len(report.allowed_chunks)} rejected={len(report.rejected_chunks)}"
        )
    return 0 if report.safe_for_generation else 1


if __name__ == "__main__":
    raise SystemExit(main())
