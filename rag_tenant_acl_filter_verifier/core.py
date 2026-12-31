"""Core tenant isolation verification for RAG query plans and retrieved chunks."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple


CLEARANCE_LEVELS: Dict[str, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


class TenantAclViolationError(ValueError):
    """Raised when RAG ACL verification payload is structurally invalid."""


@dataclass(frozen=True)
class QueryContext:
    """Authenticated caller security context for a RAG retrieval request."""

    tenant_id: str
    principal_id: str
    roles: List[str]
    clearance_level: str = "internal"
    allow_shared_corpus: bool = False

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QueryContext":
        if not isinstance(data, dict) or not str(data.get("tenant_id") or "").strip():
            raise TenantAclViolationError("QueryContext requires a non-empty 'tenant_id'")
        clearance = str(data.get("clearance_level", "internal")).lower().strip()
        if clearance not in CLEARANCE_LEVELS:
            raise TenantAclViolationError(f"Invalid clearance_level '{clearance}'")
        return cls(
            tenant_id=str(data["tenant_id"]).strip(),
            principal_id=str(data.get("principal_id") or "anonymous").strip(),
            roles=[str(r).strip() for r in (data.get("roles") or []) if str(r).strip()],
            clearance_level=clearance,
            allow_shared_corpus=bool(data.get("allow_shared_corpus", False)),
        )


@dataclass(frozen=True)
class ChunkAudit:
    """Per-chunk pre-generation authorization decision."""

    chunk_id: str
    chunk_tenant_id: str
    allowed: bool
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "chunk_tenant_id": self.chunk_tenant_id,
            "allowed": self.allowed,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class AclVerificationReport:
    """Combined query-plan and retrieved-chunk tenant isolation audit report."""

    plan_valid: bool
    leak_free: bool
    safe_for_generation: bool
    query_findings: List[str]
    allowed_chunks: List[Dict[str, Any]]
    rejected_chunks: List[Dict[str, Any]]
    chunk_audits: List[ChunkAudit] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_valid": self.plan_valid,
            "leak_free": self.leak_free,
            "safe_for_generation": self.safe_for_generation,
            "query_findings": list(self.query_findings),
            "allowed_chunks": list(self.allowed_chunks),
            "rejected_chunks": list(self.rejected_chunks),
            "chunk_audits": [a.to_dict() for a in self.chunk_audits],
        }


def _filter_guarantees_tenant(node: Any, expected_tenant: str) -> bool:
    """Return True iff the boolean filter AST strictly enforces tenant_id == expected_tenant on every branch."""
    if not isinstance(node, dict) or not node:
        return False

    if "tenant_id" in node:
        val = node["tenant_id"]
        if isinstance(val, str):
            return val == expected_tenant
        if isinstance(val, dict) and "eq" in val:
            return val["eq"] == expected_tenant
        return False

    for conj_key in ("and", "must"):
        if conj_key in node:
            branches = node[conj_key]
            if isinstance(branches, list) and any(_filter_guarantees_tenant(b, expected_tenant) for b in branches):
                return True

    if "or" in node:
        branches = node["or"]
        if isinstance(branches, list) and branches and all(_filter_guarantees_tenant(b, expected_tenant) for b in branches):
            return True

    return False


def _has_wildcard_tenant(node: Any) -> bool:
    if isinstance(node, dict):
        if "tenant_id" in node and str(node["tenant_id"]).strip() in {"*", "all", ""}:
            return True
        return any(_has_wildcard_tenant(v) for v in node.values())
    if isinstance(node, list):
        return any(_has_wildcard_tenant(item) for item in node)
    return False


def verify_query_plan(plan: Dict[str, Any], context: QueryContext) -> Tuple[bool, List[str]]:
    """Audit a vector/graph retrieval query plan for mandatory tenant & RBAC predicates."""
    if not isinstance(plan, dict):
        raise TenantAclViolationError("query_plan must be a dict")

    findings: List[str] = []
    flt = plan.get("filter")
    if not isinstance(flt, dict) or not flt:
        findings.append("MISSING_FILTER_PREDICATE: Query plan lacks mandatory metadata filter")
    else:
        if _has_wildcard_tenant(flt):
            findings.append("WILDCARD_TENANT_FORBIDDEN: Filter contains wildcard or empty tenant_id")
        if not _filter_guarantees_tenant(flt, context.tenant_id):
            findings.append(
                f"TENANT_PREDICATE_NOT_ENFORCED: Filter does not strictly lock tenant_id == '{context.tenant_id}'"
            )

    top_k = int(plan.get("top_k", 10))
    if top_k <= 0 or top_k > 100:
        findings.append(f"TOP_K_OUT_OF_BOUNDS: top_k={top_k} must be within 1..100")

    return len(findings) == 0, findings


def filter_retrieved_chunks(
    chunks: Sequence[Dict[str, Any]],
    context: QueryContext,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[ChunkAudit]]:
    """Filter retrieved vector/graph chunks against tenant, RBAC roles, clearance, and revocation."""
    allowed: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    audits: List[ChunkAudit] = []
    caller_roles = set(context.roles)
    caller_rank = CLEARANCE_LEVELS[context.clearance_level]

    for idx, chunk in enumerate(chunks):
        if not isinstance(chunk, dict):
            raise TenantAclViolationError(f"Chunk at index {idx} must be a dict")
        cid = str(chunk.get("chunk_id") or f"chunk-{idx}")
        c_tenant = str(chunk.get("tenant_id") or "").strip()
        is_shared = bool(chunk.get("is_shared", False)) and c_tenant == "global"
        revoked = bool(chunk.get("revoked", False))
        chunk_roles = [str(r).strip() for r in (chunk.get("acl_roles") or []) if str(r).strip()]
        c_class = str(chunk.get("classification", "internal")).lower().strip()
        c_rank = CLEARANCE_LEVELS.get(c_class, 99)

        reason = "OK"
        ok = True
        if revoked:
            ok = False
            reason = "REVOKED_DOCUMENT"
        elif not c_tenant:
            ok = False
            reason = "MISSING_CHUNK_TENANT"
        elif c_tenant != context.tenant_id and not (context.allow_shared_corpus and is_shared):
            ok = False
            reason = "CROSS_TENANT_LEAK_BLOCKED"
        elif c_rank > caller_rank:
            ok = False
            reason = f"CLEARANCE_DENIED({c_class}>{context.clearance_level})"
        elif chunk_roles and not (caller_roles & set(chunk_roles)):
            ok = False
            reason = "RBAC_ROLE_MISMATCH"

        audits.append(ChunkAudit(chunk_id=cid, chunk_tenant_id=c_tenant, allowed=ok, reason=reason))
        if ok:
            allowed.append(chunk)
        else:
            rejected.append(chunk)

    return allowed, rejected, audits


def verify_rag_retrieval(payload: Dict[str, Any]) -> AclVerificationReport:
    """Verify both the retrieval query plan and retrieved chunks prior to LLM generation."""
    if not isinstance(payload, dict):
        raise TenantAclViolationError("Payload must be a JSON object")

    ctx = QueryContext.from_dict(payload.get("context") or {})
    plan = payload.get("query_plan") or {}
    chunks = payload.get("chunks") or []
    if not isinstance(chunks, list):
        raise TenantAclViolationError("'chunks' must be a list of retrieved chunk objects")

    plan_valid, query_findings = verify_query_plan(plan, ctx)
    allowed, rejected, audits = filter_retrieved_chunks(chunks, ctx)
    cross_tenant_hits = any(a.reason == "CROSS_TENANT_LEAK_BLOCKED" for a in audits)
    leak_free = not cross_tenant_hits
    safe_for_gen = plan_valid and leak_free

    return AclVerificationReport(
        plan_valid=plan_valid,
        leak_free=leak_free,
        safe_for_generation=safe_for_gen,
        query_findings=query_findings,
        allowed_chunks=allowed,
        rejected_chunks=rejected,
        chunk_audits=audits,
    )
