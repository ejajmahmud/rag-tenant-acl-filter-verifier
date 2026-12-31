# RAG Tenant ACL Filter Verifier ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="RAG Tenant ACL Filter Verifier Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/rag-tenant-acl-filter-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/rag-tenant-acl-filter-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/rag-tenant-acl-filter-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**RAG Tenant ACL Filter Verifier** is a production-ready developer tool and connector: Verifies that vector/graph retrieval query plans inject mandatory tenant/RBAC metadata predicates and rejects cross-tenant document leakage before generation.

---

## 🚀 Problem Statement

Multi-tenant RAG pipelines frequently suffer from missing metadata filters, malformed OR-predicate precedence bugs, or stale shared indexes that allow one customer's embeddings or graph nodes to leak into another tenant's LLM context window.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Req["Query Plan + Retrieved Chunks"] --> Plan["Mandatory AND Tenant AST Verifier"]
    Req --> Chunk["Post-Retrieval Chunk ACL Guard"]
    Plan --> Gate["Pre-Generation Isolation Gate"]
    Chunk --> Gate
    Gate --> Rep["AclVerificationReport"]
```

---

## 📊 Performance Benchmarks

| Metric | Top-Level Filter Check | Post-Gen Output Guard | RAG Tenant ACL Verifier | Improvement |
|---|---|---|---|---|
| OR-Predicate Bypass | Vulnerable to `or:[tenant,public]` | Too late (already in prompt) | AST check guarantees conjunctive tenant lock | **Blocks filter-tree bypass** |
| Pre-Gen Leakage | Unchecked vector hits | Probabilistic PII scan | Deterministic tenant + RBAC + clearance drop | **Zero cross-tenant leaks** |
| Revoked/Stale Docs | Served until re-indexed | Ignored | Immediate `revoked` & ACL exclusion | **Instant access revocation** |

---

## 🛠️ Installation & Quickstart

```bash
pip install rag_tenant_acl_filter_verifier
```

### Python API

```python
from rag_tenant_acl_filter_verifier import verify_rag_retrieval

report = verify_rag_retrieval({
    "context": {
        "tenant_id": "tenant-alpha",
        "principal_id": "user-42",
        "roles": ["analyst", "finance-read"],
        "clearance_level": "confidential",
    },
    "query_plan": {
        "collection": "tenant_alpha_docs",
        "top_k": 5,
        "filter": {"and": [{"tenant_id": "tenant-alpha"}, {"acl_roles": {"in": ["analyst", "finance-read"]}}]},
    },
    "chunks": [
        {"chunk_id": "c1", "tenant_id": "tenant-alpha", "acl_roles": ["analyst"], "classification": "internal", "text": "Q4 ledger"},
        {"chunk_id": "c2", "tenant_id": "tenant-beta", "acl_roles": ["analyst"], "classification": "internal", "text": "Beta secret"},
    ],
})
print(report.plan_valid, report.leak_free, len(report.allowed_chunks), len(report.rejected_chunks))
```

### CLI Usage

```bash
rag-tenant-acl-filter-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
