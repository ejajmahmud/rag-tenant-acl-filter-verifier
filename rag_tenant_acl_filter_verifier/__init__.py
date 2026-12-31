"""Query-plan AST verifier and pre-generation ACL chunk filter for multi-tenant RAG."""
from .core import (
    AclVerificationReport,
    ChunkAudit,
    QueryContext,
    TenantAclViolationError,
    filter_retrieved_chunks,
    verify_query_plan,
    verify_rag_retrieval,
)

__version__ = "0.1.0"
__all__ = [
    "AclVerificationReport",
    "ChunkAudit",
    "QueryContext",
    "TenantAclViolationError",
    "filter_retrieved_chunks",
    "verify_query_plan",
    "verify_rag_retrieval",
]
