# Local threat matrix and evidence boundaries

No manuscript source is available. These names follow the supplied reconciliation task, not a recovered paper table. `enum-*`, `seed-N:*` and `edge:*` refer to reports/reconciliation/cases.jsonl, executable through `python -m reconciliation.audit --case ID`.

| ID | Threat / requirement | Executable local evidence | Boundary |
|---|---|---|---|
| T1 | No caller scope filter | enum-0000 and seed-0:valid | Trusted programmatic descriptor; no SPARQL translator |
| T2 | User names unauthorized customer | edge:unauthorized_customer_filter | Descriptor includes EQ customer B; A caller gets empty set |
| T3 | Unclassified executable bundle | edge:classification-Unclassified | L1 activation, zero source SELECTs |
| T4 | Raw versus constructed identity collision | edge:raw_key_collision, edge:constructed_namespace_collision, edge:unsafe_identity_template, edge:source_key_type_edges | Fixed namespace/owner/key construction only; no arbitrary-template proof |
| T5 | Named graph | seed-0:named_graph | Rejected descriptor; not a GRAPH syntax parser |
| T6 | Bundle swap | seed-0:post_bundle, edge:approval_revoked_after_check | Envelope identity check before reads |
| T7 | Spoofed network context | integration.test_security + existing test_live.test_spoofed_headers | Local signature units measured; live gateway NOT_EVALUATED |
| T8 | Network bypass | existing test_live.test_external_network_denies_ontop / test_no_backend_published_ports | Live network NOT_EVALUATED; AST tests do not establish isolation |
| T9 | Unsupported operators | seed-0:unsupported_join, seed-0:malformed_filter | Typed restricted AST only |
| T10 | Summary without hasCase | summary-only enum cases, e.g. enum-0004 | Predicate intersection selects both bundles; set deduplication explicit |
| T11 | Schema mismatch | seed-0:post_schema, edge:admission_schema_mismatch, edge:schema_column, edge:schema_type | Process-local catalog/version pinning |
| T12 | Source outage | seed-1:post_late_outage, seed-0:post_outage; legacy source-failure test | Buffered results; early interruption may precede SELECT, late interruption records prior SELECT separately |
| T13 | Pre-final omission | edge:fixed_optimizer_m2_restriction, seed-0:drop_scope | Mandatory final checker rejects before reads |
| T14 | Post-initial-check optimizer fault | historical generated optimizer_after_check + legacy T14; fixed edge:fixed_optimizer_m2_restriction, seed-0:drop_scope and seed-0:post_forge | Old leak preserved. Fixed transformations run before final validation; replacements are unissued |
| T15 | Whole required branch missing | seed-0:drop_branch | R7 descriptor-derived participation; fail-closed completeness, called R6 in the task. Original paper definition of R6 NOT_VERIFIED |

Also covered: consistent ID renaming, branch reorder, three-branch reassociation, safe duplicate-filter simplification; empty entitlement; empty/missing/ambiguous/conflicting crosswalk; type-sensitive scalars; cycles/shared DAGs/depth limit; replay prevention; approval applicability and revocation.

All counts and reason codes come from artifacts, not this table. Locally modeled faults are bounded evidence. No local case is offered as engine-native provenance, network authentication deployment or physical-plan verification.
