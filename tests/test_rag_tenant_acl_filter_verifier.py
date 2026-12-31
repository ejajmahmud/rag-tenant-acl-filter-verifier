import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from rag_tenant_acl_filter_verifier import (
    QueryContext,
    TenantAclViolationError,
    filter_retrieved_chunks,
    verify_query_plan,
    verify_rag_retrieval,
)
from rag_tenant_acl_filter_verifier.cli import main


class TestRagTenantAclFilterVerifier(unittest.TestCase):
    def _ctx(self):
        return QueryContext(
            tenant_id="tenant-a",
            principal_id="user-1",
            roles=["eng", "docs-read"],
            clearance_level="confidential",
        )

    def test_valid_plan_and_matching_chunks_pass(self):
        rep = verify_rag_retrieval(
            {
                "context": {"tenant_id": "tenant-a", "principal_id": "u1", "roles": ["eng"], "clearance_level": "internal"},
                "query_plan": {"top_k": 5, "filter": {"and": [{"tenant_id": "tenant-a"}]}},
                "chunks": [{"chunk_id": "c1", "tenant_id": "tenant-a", "acl_roles": ["eng"], "classification": "internal"}],
            }
        )
        self.assertTrue(rep.plan_valid)
        self.assertTrue(rep.leak_free)
        self.assertTrue(rep.safe_for_generation)
        self.assertEqual(len(rep.allowed_chunks), 1)

    def test_or_injection_and_wildcard_tenant_rejected(self):
        ok_or, findings_or = verify_query_plan(
            {"top_k": 5, "filter": {"or": [{"tenant_id": "tenant-a"}, {"public": True}]}},
            self._ctx(),
        )
        self.assertFalse(ok_or)
        self.assertTrue(any("TENANT_PREDICATE_NOT_ENFORCED" in f for f in findings_or))

        ok_wc, findings_wc = verify_query_plan(
            {"top_k": 5, "filter": {"tenant_id": "*"}},
            self._ctx(),
        )
        self.assertFalse(ok_wc)
        self.assertTrue(any("WILDCARD_TENANT_FORBIDDEN" in f for f in findings_wc))

    def test_cross_tenant_chunk_leak_blocked(self):
        rep = verify_rag_retrieval(
            {
                "context": {"tenant_id": "tenant-a", "principal_id": "u1", "roles": ["eng"], "clearance_level": "confidential"},
                "query_plan": {"top_k": 5, "filter": {"tenant_id": "tenant-a"}},
                "chunks": [
                    {"chunk_id": "ok", "tenant_id": "tenant-a", "acl_roles": ["eng"], "classification": "internal"},
                    {"chunk_id": "leak", "tenant_id": "tenant-b", "acl_roles": ["eng"], "classification": "internal"},
                ],
            }
        )
        self.assertFalse(rep.leak_free)
        self.assertFalse(rep.safe_for_generation)
        self.assertEqual([c["chunk_id"] for c in rep.allowed_chunks], ["ok"])
        self.assertEqual([c["chunk_id"] for c in rep.rejected_chunks], ["leak"])

    def test_rbac_clearance_revoked_and_shared_corpus(self):
        ctx = QueryContext("tenant-a", "u1", ["eng"], "internal", allow_shared_corpus=True)
        allowed, rejected, audits = filter_retrieved_chunks(
            [
                {"chunk_id": "shared", "tenant_id": "global", "is_shared": True, "classification": "public"},
                {"chunk_id": "rev", "tenant_id": "tenant-a", "revoked": True},
                {"chunk_id": "hi", "tenant_id": "tenant-a", "classification": "restricted"},
                {"chunk_id": "role", "tenant_id": "tenant-a", "acl_roles": ["finance"]},
            ],
            ctx,
        )
        self.assertEqual([c["chunk_id"] for c in allowed], ["shared"])
        self.assertEqual(len(rejected), 3)
        self.assertEqual({a.reason for a in audits if not a.allowed}, {"REVOKED_DOCUMENT", "CLEARANCE_DENIED(restricted>internal)", "RBAC_ROLE_MISMATCH"})

    def test_invalid_context_raises(self):
        with self.assertRaises(TenantAclViolationError):
            verify_rag_retrieval({"context": {}, "query_plan": {}})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["reports"][0]["safe_for_generation"])
        self.assertFalse(data["reports"][1]["safe_for_generation"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rag.json"
            p.write_text(
                json.dumps(
                    {
                        "context": {"tenant_id": "t1", "principal_id": "u1", "roles": ["r1"]},
                        "query_plan": {"top_k": 5, "filter": {"tenant_id": "t1"}},
                        "chunks": [],
                    }
                ),
                encoding="utf-8",
            )
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["safe_for_generation"])
