# Secure Retriever — Authorization-Aware RAG

**AI Security Through Code | AI Security Patterns Series**  
Author: Anuj Varma | https://anuj.com

## Overview

The Secure Retriever is the data access layer for enterprise AI. It retrieves relevant documents only from the set the authenticated principal is authorized to read. Authorization is enforced outside the LLM, before ranking and again before model invocation.

## Architecture

```text
Verified identity -> Prompt inspection -> Secure Retriever
                                          |-- Tenant isolation
                                          |-- ACL / RBAC / ABAC
                                          |-- Explicit deny
                                          v
                                  Authorized vector search
                                          v
                                  Current ACL revalidation
                                          v
                                  Context inspection / limits
                                          v
                                  Structured reference data -> LLM
                                          |
                                          +--> Security audit events
```

## Files

- `secure_retriever.py`: complete offline implementation and demonstration.
- `test_secure_retriever.py`: 13 automated security regression tests.
- `gemini_adapter.py`: optional Vertex AI model adapter.
- `requirements.txt`: optional Google Gen AI SDK dependency.

## Quick start

Python 3.10 or later. The core uses only the standard library.

```bash
python secure_retriever.py
python -m unittest -v
```

Expected demonstration result: `Approved context: handbook`. Confidential payroll, cross-tenant documents and a document containing a recognized injection pattern do not reach the mock model. JSON audit events appear on stderr.

## Usage

```python
from secure_retriever import Principal, Document, VectorStore, SecureRetriever, SecureRAG, MockLLM

principal = Principal('alice', 'acme', 'engineering', 'internal',
                      roles=frozenset({'employee'}))
doc = Document('handbook', 'acme', 'Payroll schedule is monthly.',
               'internal', roles=frozenset({'employee'}))
rag = SecureRAG(SecureRetriever(VectorStore([doc])), MockLLM())
print(rag.answer(principal, 'payroll schedule'))
```

## Authorization policy

All of the following must hold: same tenant, known classification and clearance, sufficient clearance, matching department (or wildcard document department), no explicit user/group deny, and at least one explicit user/group/role grant. No grant means deny. Public classification does not imply anonymous access. Roles and groups are OR-based grants; classification and department are additional AND-based constraints. These are illustrative policy choices.

Principal attributes and document ACLs must be supplied by trusted server-side systems, never by user prompts or unverified request fields. The reference code does not authenticate users itself.

## Retrieval and inspection

The local store filters eligible documents before ranking by cosine similarity of normalized word-count vectors. This is lexical retrieval, not learned semantic embedding search. Replace LocalEmbedder and VectorStore with production equivalents that enforce authorization filters server-side before ranking. Do not silently fall back to unfiltered search.

Current documents are fetched and checked again after ranking. Context inspection detects a limited set of injection, credential and sensitive-data patterns. Documents that fail inspection or exceed the context budget are omitted. The combined JSON payload is also inspected. The default top-k is 5 and the context budget is 12,000 characters; query limit is 4,000 characters and serialized payload limit is 32,000 characters. These are character limits, not token limits.

If no authorized supporting documents remain, the model is not called. Inspection exceptions block model invocation. Structured context and system instructions help separate data from instructions but cannot guarantee model compliance.

## Vertex AI integration (optional)

```bash
pip install -r requirements.txt
gcloud auth application-default login
```

Enable Vertex AI and grant appropriate IAM permissions. Set `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION` (defaults to global), and `GEMINI_MODEL` (a supported model identifier). Then replace MockLLM in the usage example:

```python
from gemini_adapter import GeminiLLM
rag = SecureRAG(SecureRetriever(VectorStore([doc])), GeminiLLM())
print(rag.answer(principal, 'payroll schedule'))
```

Use workload identity in production. Only transmit data to a model endpoint approved for its classification and residency requirements. The adapter has not been tested against a live endpoint.

## Prompt Firewall integration

The SecureRAG constructor accepts a `prompt_check` callback returning a boolean. To use the separate Prompt Firewall pattern, adapt its inspection decision to this interface and bind the verified principal to the corresponding firewall user. Keep document ACL enforcement independent of prompt inspection.

## Audit logging

Events include timestamp, request ID, principal ID, tenant, event type and relevant document IDs. Raw prompts and document bodies are not logged by the reference audit logger. Configure centralized logging with restricted access, retention and tamper-resistant storage. Document IDs and identities may themselves be sensitive. The logger is not an immutable audit store and does not guarantee durable delivery.

## Testing

The 13 local tests cover valid grants, tenant isolation, clearance, department, explicit deny, default deny, unknown classification, pre-ranking filtering, post-ranking authorization, poisoned context, prompt rejection, successful retrieval and inspection failure. Run `python -m unittest -v` after changes. All 13 passed in the local execution environment at creation time.

## Production hardening and limitations

- Authenticate via verified OIDC tokens; resolve current entitlements and tenant from trusted sources.
- Use authoritative ACL metadata and versioned documents; propagate source ACL changes to every indexed chunk.
- Use a vector backend with native authorization prefilters and tenant isolation. Never send unauthorized content to an external embedding or reranking service.
- Handle revocation races with a consistent authorization snapshot or transactional/versioned enforcement. The local recheck does not eliminate time-of-check/time-of-use races.
- Replace pattern matching with semantic injection detection and enterprise DLP; measure false positives and negatives.
- Enforce token budgets, request limits, timeouts and bounded concurrency. Reject malformed metadata and duplicate document IDs at ingestion.
- Implement output guardrails, verified citations and separate Tool Gateway authorization. This repository does not implement those controls.
- Partition caches by tenant and authorization scope, invalidate on revocation, and avoid leaking search scores or unauthorized document existence.
- Protect the vector store, model endpoint and logs with least privilege, encryption and network controls.
- Test with adversarial and multi-tenant workloads before production. The reference store is in-memory, not a production vector database. The mock model lists document IDs rather than generating answers.

## AI Security Patterns

Prompt Firewall protects inputs; Secure Retriever protects accessible context; Model Guardrails protect responses; Tool Gateway controls execution; AI Audit Trail establishes accountability. These layers complement rather than replace one another.

Enterprise AI security assessments: https://anuj.com/enterprise-ai-security-audit/

Adversarial AI testing: https://artificialcounterintelligence.com/

## License

No software license has been selected. Choose one before public redistribution.
