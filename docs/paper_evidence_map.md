# Manuscript evidence map

No complete manuscript or bibliography was found in this project. The claims below come from the supplied task/specifications; they are proposed wording changes, not edits to an unseen manuscript. No LaTeX compile was attempted: NOT_RUN (source absent). This is not a submission-readiness review.

| Claim / proposed wording | Evidence | Profile and assumptions | Status |
|---|---|---|---|
| MappingBundle jointly supplies identity, ownership, status, summary from one row | implemented_contract.md; restricted.MappingBundle; activation cases | Fixed schemas, functional row properties, trusted semantic mapping metadata | SUPPORTED for this prototype |
| Join-free running example | typed AST and unsupported_join family | Crosswalk is trusted metadata resolved before checking; no arbitrary property joins | SUPPORTED within scope |
| Use SELECT DISTINCT in illustrative query | Primary SET oracle; duplicate-summary diagnostics | This is explanatory syntax; primary profile has no SPARQL parser | SUPPORTED semantics; manuscript edit pending |
| Descriptor-derived mapping completeness, R7 | required() intersection lookup; drop_branch/duplicate_branch/unexpected_known_mapping | Trusted descriptor independent of candidate scans | SUPPORTED |
| Mapping ID presence proves query translation | No such evidence | Structural participation does not prove general semantic translation | UNSUPPORTED; remove |
| pi_1 differs from pi_2 | Manual oracle A→A vs A→acct-101, B→B vs B→acct-202 | Trusted crosswalk validity and pinned snapshot | SUPPORTED |
| T4 protects arbitrary identity templates | Only fixed namespace-owner-key construction and uniqueness checks | Custom template rejected | UNSUPPORTED broadly; narrow wording |
| Final AST is checked after modeled transformations | Engine.admit transform-before-check; mutation suite and issued Envelope | Checker, descriptor/config metadata, compiler and SQLite trusted | SUPPORTED for restricted AST |
| Final database-native physical plan is independently checked | None | SQL compiler and database remain trusted | UNSUPPORTED; remove |
| Historical optimizer fault was prevented | Archived T14 and original audit show leaks | Old pre-check-only pipeline | UNSUPPORTED; retain historical finding |
| Fixed pipeline prevents modeled unsafe optimizer changes | B_FINAL_VALIDATION results and SQL traces | Modeled AST transformations only | SUPPORTED bounded evidence |
| General security from thousands of cases | None | Deterministic bounded model generation | UNSUPPORTED; no attack-probability claim |
| Live Envoy/Ontop integration enforces L3 | No native plan adapter; live tests unavailable | Local signature units are not deployment evidence | NOT_RUN / UNSUPPORTED adapter claim |
| Engine-native provenance survives normalization | No supported adapter implemented | Exact hook and semantic adapter unresolved | UNSUPPORTED; future work |
| External-process DDL race is closed | Only shared RLock test | All accesses must obey process-local coordination | UNSUPPORTED broadly; state assumption |
| SHACL equivalence/conformance | Structural Python validators only | No SHACL engine | UNSUPPORTED; replace with structural correspondence |
| Novel separate checker relative to closest work | No verified closest-work analysis | No research papers inspected in this reconciliation | UNSUPPORTED / unresolved |

Replace mixed audit headlines with A primary, B final-validation, C unsupported semantics, D legacy trust-boundary and E integration units/live/native categories. Show result counts from the current report only after reading it. T15 should name descriptor-required branch participation (R7) and fail-closed behavior; the original R6 wording must be checked against the missing manuscript. Do not erase the spec-4 bag/grammar findings: explain why the new declared SET contract changes their classification.
