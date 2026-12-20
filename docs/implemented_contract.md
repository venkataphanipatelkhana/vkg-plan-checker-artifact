# Implemented contract: vkg-set-1

## Primary language and descriptor

Read-only typed plans; SET results. Exact nodes: Scan, Restrict, Filter, Project, binary Union. Join exists only as an invalid test node. No subqueries, aggregation, paths, UDFs, arbitrary SQL or SPARQL parsing. One source relation per MappingBundle. Limits: eight bundles, depth 48, 256 visited nodes; cycles and shared-plan-node DAGs reject. IDs are 1–64 characters matching `[A-Za-z0-9][A-Za-z0-9_.:-]*`, independent of mapping IDs. Association and order of compatible unions do not affect sets.

A protected Scan must be the immediate child of exactly one Restrict with the same occurrence ID, trusted physical scope column and exactly matching typed authorization set. ApprovedUnprotected Scan may be bare; redundant restrictions reject. Restrict wraps Scan only. There is no mandatory Union root. Scan/Restrict output the ordered logical schema `(case_id TEXT, customer TEXT, status TEXT, summary TEXT)`. Full-schema descriptors need no Project; every narrower or reordered schema requires an explicit Project. Union child schemas must match in order and type.

Descriptor contains requested semantic predicates, ordered output schema, SET result mode, profile version, and explicit supported row conditions. Named-graph and BAG requests reject at this programmatic boundary. No GRAPH or SPARQL parser claim. Conditions support TEXT EQ and NE over logical columns; every selected scan must have all descriptor conditions on its ancestor path. Only conditions declared by the descriptor may appear; additional narrowing filters reject. Duplicate identical conditions are supported and safely simplified. Descriptor translation is trusted programmatic input, not inferred from candidate scans. Mapping-ID participation alone does not prove arbitrary translation correctness.

Scalar encoding distinguishes TEXT/str, INTEGER/int and BOOLEAN/bool; bool is never accepted as int. All source/output fields and ownership keys in this profile are TEXT; integer/boolean filter operands for TEXT columns reject. NULL scalar entitlements reject. Source columns are NOT NULL. SQLite TEXT affinity normalizes inserted integers; the profile does not preserve numeric source-key types. Text `1` and `01` are distinct; insertion of numeric 1 at an existing text key is rejected by uniqueness. Empty entitlement sets produce an IN () restriction and empty result, including with an empty crosswalk; no broad fallback.

Projection order is significant. Results are frozensets of tuples of tagged Scalar values; deduplication occurs only at the result boundary. Duplicate summaries intentionally collapse. Bag counts are diagnostic only. Source rows with unexpected NULL output fail execution without returning buffered results.

## MappingBundle and R7

MappingBundle records ID, base relation, key/scope/status/summary source columns, namespace, produced predicates, entitlement domain, classification, policy/approval and fixed identity construction. Source schema must contain NOT NULL TEXT fields and a composite primary key on scope and local key. Each row jointly supplies its case, customer, status and summary. This join-free example assumes one value per functional property, row uniqueness, trusted semantic metadata and fixed identity construction. Bundles are not arbitrary R2RML triples maps; independently generated-property joins and cross-bundle entity merging are unsupported.

Identity is the SQLite JSON array of namespace, source owner and local key. Namespaces must be distinct allowlisted identifiers; custom templates reject. Raw IDs can overlap across sources/customers; identical constructed namespace configurations reject. General identity-template correctness is not established. Tested fixtures include raw collisions, duplicate summaries and a rejected unsafe-template diagnostic. Deliberate shared resources across bundles are unsupported.

**Descriptor-derived mapping completeness (R7):** independently select executable bundles whose produced-predicate sets intersect requested descriptor predicates. Unknown or unprovided predicates reject. All selected bundles expose the same logical row schema; known source-specific `current`, `legacy`, `archive` predicates allow single-source selection without narrowing the full inventory. Each required mapping must occur exactly once; unexpected mappings and duplicate occurrences reject. R2 is immediate authorization coverage; R7 is participation; translation correctness remains a separate bounded assumption/check.

## Activation and identity pinning

Executable mappings are the inventory. Protected / ApprovedUnprotected are the only classifications. Policies resolve in a local trusted registry. Public approvals include active state, target mapping ID and mapping content digest; registry changes affect bundle identity. This is a local prototype registry, not a deployed authority. Structural constraints correspond to the documented fields; no SHACL conformance or equivalence is claimed.

Canonical A/B entitlements are TEXT. M1 resolves to A/B; M2 resolves to acct-101/acct-202. The bijective crosswalk rejects duplicates/conflicts and missing nonempty resolutions. Its complete contents plus version are pinned separately. Empty authorization needs no crosswalk match, though malformed/conflicting crosswalk metadata still rejects. Mapping namespaces, policies, approvals, configuration version, profile and empty entailment configuration participate in bundle identity. Catalog plus SQLite schema version are pinned separately.

## Final-check pipeline

Candidate → modeled transformation → mandatory final validation → immutable issued Envelope → controlled SQL compilation → buffered execution. All modeled AST transformations occur before the final checker. There is no unchecked optimizer in execute(). Errors return structured ERROR and no envelope. Invalid inputs return REJECT with reason codes; accepted plans return ACCEPT with an envelope.

Envelope stores the exact final immutable AST, descriptor and identity, bundle identity, caller snapshot, typed per-mapping authorization values, crosswalk identity, schema identity, checker version and type-preserving canonical AST digest. Canonical JSON tags types/classes, sorts only sets, and preserves tuples/projections. No Python hash() is used as an evidence identity. Object hashes used internally for frozensets are not security identities.

The executor accepts only an object issued by that Engine, once. Replacement objects with matching digests are not issued capabilities. It checks envelope integrity and current bundle/caller/crosswalk/schema identities before source SQL. Ordinary frozen-object mutation is prevented; forced field changes are caught by the stored envelope digest. Python arbitrary code execution capable of changing checker/registry/compiler internals is outside scope. This capability is not network authentication.

Only allowlisted source/logical identifiers enter SQL syntax. Values are bound parameters. The trusted compiler translates the exact envelope AST with UNION ALL and final typed set deduplication; the database and compiler remain trusted. This does not validate arbitrary emitted SQL or a database physical plan. The independent record oracle supplies differential evidence for the tested compiler fragment.

A shared process-local RLock spans admission or pre-execution checks through complete source fetching. Store.ddl uses the same lock; a thread test demonstrates serialization. External processes, uncoordinated raw connection access and external DDL are not protected by this lock. Runtime errors return no partial result. Test-only interruption before source work and failure after a first fetch are distinguished; prior reads are not mislabeled as reads after rejection.

## Historical and integration boundaries

Legacy pre-check-only behavior is in legacy_core.py and immutable historical archives, never the default Engine/core API. Its T14 leak is retained as a baseline. The optional HTTP/SPARQL integration has not been adapted to this new descriptor/Envelope API and has no engine-native provenance adapter. Local signing tests, Docker readiness, stack execution and native plan inspection are separate evidence categories. No live Ontop enforcement or production-security claim follows from this profile.
