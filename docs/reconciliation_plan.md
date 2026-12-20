# Reconciliation plan and repository audit

The project is an isolated directory, not a Git checkout. Git status/revision are unavailable; content hashes provide revision identities. No manuscript (.tex/.bib) or repository AGENTS.md was found inside the project. No dependencies will be installed.

Existing paths: vkg_coverage/core.py (old AST, planner, checker, compiler and pre-optimization ticket executor); oracle.py (set fixture oracle); demo.py; tests/test_core.py; generated/run.py and generated/oracle.py (specification-4 bag audit); integration/security.py and service.py (local context signing and private query bridge); integration/test_security.py and test_live.py; compose.yaml. Existing entry points are run_checks.py, python -m generated.run, and integration/run.py.

Baseline copies and rerun logs live in history/spec4-original. Preserved reports are a byte copy from before reconciliation; baseline rerun results are separately named. Actual commands, exits and environment are recorded, not inferred from previous answers. The historical generated gate is expected to fail; its source, seeds and counterexamples are retained.

Mismatch: old engine forces Project→Union and mapping-id:0; old oracle returns sets while audit requires bags; old post-check fault hook executes unchecked; Scope has no occurrence field; shallow asdict-based hashes do not encode class types. The new primary contract explicitly selects SET, permits single branches and arbitrary IDs, adds descriptors and explicit Restrict, and validates after all modeled transformations. Bag diagnostics and old optimizer leaks remain separate experiments.

Plan: add a deeply immutable restricted AST, typed scalars, mapping-bundle registry and independent descriptor lookup; validate trees/resources/schema/restrictions/output; create single-use issued envelopes containing the final AST and pinned versions; compile only that AST to parameterized SQLite SQL. Add independent immutable-record oracle and admission evaluator, primary/mutation/unsupported/historical suites, a threat matrix and manuscript evidence map.

Trusted: metadata/approval registry/caller registry, process-local schema and crosswalk coordination, final checker, SQL compiler and SQLite. Digest is identity, not authorization. Python code execution in the trusted process and external DDL are out of scope. Real Ontop adapter remains UNIMPLEMENTED; Docker readiness cannot establish provenance. Source-only descriptors and full-inventory predicate selection will be explicit. No general RDF, joins, SQL, SPARQL, SHACL, or production authentication claim.

Unresolved work: native Ontop mapping-provenance interception, live network testing on working Docker, complete manuscript and closest-work sources, external-process concurrency, large-scale/performance evidence. These will remain separately labeled rather than simulated with hand-built plans.
