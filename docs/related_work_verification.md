# Related-work verification TODO

No closest-work papers, bibliographic source or complete manuscript were supplied. No paper excerpts/page numbers were inspected during this reconciliation. No citations are fabricated here. Novelty remains unresolved.

| Exact claim needing verification | Separate checker? | Required evidence |
|---|---|---|
| Closest VKG authorization systems rely solely on query rewriting | NOT_ESTABLISHED | Read specified papers' threat models, implementation and evaluation; locate any independent validation component |
| A separate final-plan validator is novel | NOT_ESTABLISHED | Search independent query-transformation validation, translation validation, proof-carrying query plans and database authorization verification |
| Existing systems do not preserve mapping-occurrence provenance | NOT_ESTABLISHED | Engine/source-specific API and implementation evidence; distinguish lack of public documentation from absence |
| This profile is semantically equivalent to arbitrary Ontop/SPARQL plans | NOT_ESTABLISHED | Supported hook, provenance, operator semantics and an executable adapter; currently unimplemented |
| A comparable system's optimizer is in or out of its trust boundary | NOT_ESTABLISHED | Inspect exact assumptions and post-rewrite execution binding; do not infer from diagrams alone |

NOT_ESTABLISHED is not evidence of absence. A bounded distinction may eventually be justified around the explicit descriptor intersection, immediate restrictions, final immutable envelope and tested trust boundary, but this task supplies implementation evidence only, not a verified novelty result.

The earlier Ontop engineering investigation is preserved in integration/README.md with official API/source links. It establishes the unresolved engineering hook requirement, not a literature comparison. No new engine-capability investigation or paper search was claimed in this reconciliation.
