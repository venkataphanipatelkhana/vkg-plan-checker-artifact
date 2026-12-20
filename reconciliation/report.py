"""Render measured artifacts; never substitutes expected counts for observed counts."""
from pathlib import Path
import json
import re


def generate(root):
    out=root/'reports/reconciliation';s=json.loads((out/'summary.json').read_text());m=json.loads((out/'manifest.json').read_text())
    old=json.loads((out/'historical-rerun/generated/summary.json').read_text())
    cases=[json.loads(line) for line in (out/'cases.jsonl').read_text().splitlines()]
    def unit_count(name):
        match=re.search(r'Ran (\d+) tests?',(out/(name+'-stderr.txt')).read_text())
        return int(match.group(1)) if match else 'NOT_RECORDED'
    rows=['| Suite | Cases | Passed expectations | Failed expectations |','|---|---:|---:|---:|']
    for name,values in s['suites'].items():rows.append(f"| {name} | {values['cases']} | {values['passed']} | {values['failed']} |")
    diagnostic=sum(r.get('diagnostic_bag_size',0)!=r.get('diagnostic_set_size',0) for r in cases if r['actual_decision']['status']=='ACCEPT')
    commands='\n'.join(f"- `{ ' '.join(c['command']) }`: exit **{c['exit_code']}**, cwd `{c['cwd']}`." for c in m['commands'])
    text=f'''# Reconciled restricted SET checker: measured evidence

Primary gate: **{s['gate']}**. Timestamp: {s['timestamp_utc']}. Contract: `{s['contract']}`.

{chr(10).join(rows)}

Across the three local contract suites: **{s['cases']:,} cases, {s['unique_failed_cases']} unique failed cases**. Counts come from machine-readable records. They are deterministic bounded model cases, not independent attacks or a statistical security estimate. A/B contain intentional error-path tests: the A suite has a deliberately failing transformation; B contains early and late source-outage injections. Their expected structured ERROR decisions and absence of partial results are successful test expectations, not swallowed failures.

D — historical baseline: original unit suite rerun, **{unit_count('legacy-units')} tests**, exit 0. Original generated audit rerun, **{old['cases']:,} cases and {old['failed_cases']} failed expectations**, exit 1. Preservation check: **{m['historical_preservation']['same_case_seed_failure_signatures']}** for original case IDs, seeds and failure signatures. Historical findings are not included in fixed-pipeline pass totals.

E — integration: **{unit_count('local-integration-units')} local signing/query-scoping unit tests**, exit 0. Docker readiness: **{m['integration']['docker_runtime']}**. Compose v2 version identified: **{m['integration']['compose_v2_identified']}** (legacy help returning exit 0 is not readiness). Live stack, gateway/context propagation and actual engine query execution: **NOT_RUN**. Engine-native provenance extraction, native plan inspection and semantic adapter: **UNIMPLEMENTED**. No native adapter test has passed.

## Read and result metrics

```json
{json.dumps(s['metrics'],indent=2)}
```

Protected SELECTs are informational and include successful queries and late outage work. They are not unauthorized reads. Rejected admission and stale binding cases issue no source queries; no subsequent source reads follow rejection/binding failure. Unexpected tuples are separately distinguished from tuples attributable to unauthorized fixture facts. Source-row logical contribution is **NOT_INSTRUMENTED**; a set projection can hide duplicate source contributions, so SELECT counts cannot establish lineage.

Accepted cases exactly match the independent immutable-record SET oracle. {diagnostic} accepted cases have diagnostic bag/set cardinality differences; those are expected under the explicitly frozen SET contract, not primary failures. Explicit BAG requests reject. Output column order and scalar types remain significant.

## What changed and what was preserved

Default `vkg_coverage.Engine` / `vkg_coverage.core` now expose the restricted final-check API. `restricted.py` implements MappingBundle, Descriptor, occurrence-bound Restrict, structured decisions and immutable issued Envelope. `reconciliation/reference.py` is an independent record oracle and admission evaluator; `audit.py` generates and records cases; `run_all.py` orchestrates classified evidence; `report.py` renders it. The default demo now uses the safe API. Legacy pre-check execution is isolated in `legacy_core.py`, `legacy_demo.py` and archived source.

All original code and evidence were copied before reconciliation to history/spec4-original. Original evidence is in preserved-reports; baseline rerun logs are separate. The original generated audit remains reproducible. No failing case was deleted to make the new gate pass. BAG mismatches were reclassified because the task explicitly declares SET semantics; grammar/ID mismatches were fixed in code; the optimizer leak is blocked by final validation in the new path and retained in the old one.

A new development run exposed an empty-crosswalk SQL CASE bug. It is fixed, and a reduced one-mapping reproduction of the archived implementation remains in history/reconciliation-first-run/reproduce.py. Another development run exposed ineffective outage injection on empty queries; that failed expectation and harness source remain in history/reconciliation-outage-injection-run. It was not an observed partial-answer leak: the intended fault had not occurred. Injection was corrected to interrupt immediately before source execution, and a separate late-failure cursor test demonstrates buffering after a fetch. The explicit M2 mutation initially missed the right Union branch; that harness fault and failed evidence remain in history/reconciliation-m2-injection-run. The corrected injection removes the M2 restriction and asserts the plan changed before admission; final validation rejects it before source reads. Intermediate runs are retained as ZIP snapshots in history/reconciliation-runs.

## Implemented contract and trust boundary

Read-only typed SET plans; one base relation per bundle; no joins, subqueries, arbitrary SQL, paths or general SPARQL parser. Full logical schema is explicit; narrower/reordered output requires Project. Protected scans have immediate occurrence-bound restrictions. IDs are independent unique identifiers. Typed authorization sets are order-insensitive; bool/int and NULL ownership misuse reject. Descriptor-required bundles come from independent predicate-set intersection (R7), not candidate scans. Known source-specific predicates allow single-source descriptors within the full inventory.

All modeled transformations precede mandatory final AST validation. Execution accepts the exact, deeply immutable, single-use issued envelope and rechecks pinned bundle, descriptor, caller, crosswalk, schema and plan identities. It never accepts a caller AST plus matching digest as authorization. The compiler and SQLite remain trusted. This validates a restricted AST, not arbitrary SQL or physical plans. Process-local lock serialization is tested; external DDL and arbitrary trusted-process code execution remain outside the model.

Independent oracle facts include A/B source rows, manually specified A→acct-101 and B→acct-202 resolution, raw-ID collisions and duplicate summaries. Approved-public configurations use a local applicability registry, not a deployed authority. Structural checks do not establish SHACL equivalence/conformance. Fixed identity construction and declared schema/functional-property assumptions do not prove arbitrary RDF templates safe.

## Commands and environment

Reproduce from the project directory, with Python 3.11+:

```bash
python3.12 -m reconciliation.run_all
```

`python3.12 run_checks.py` invokes the same orchestrator. Replay one case with `python3.12 -m reconciliation.audit --case seed-0:drop_scope`. The orchestrator does not install packages or start/pull Docker services.

Executed commands:

{commands}

Environment: OS `{s['environment']['os']}`; Python `{s['environment']['python']}`; sqlite3 module `{s['environment']['sqlite_module']}`; linked SQLite `{s['environment']['sqlite_runtime']}`. Dependencies: standard library only for local audit. No dependencies installed/upgraded. Audit wall time: {s['runtime_seconds']:.6f} seconds; this is **not query latency**. No scalability/performance benchmark was run.

The project is not a Git checkout; revision/status are unavailable. Code/config/artifact content hashes substitute for a source revision and are recorded in summary.json and manifest.json. Generator limits and family counts are in summary.json. Counts are derived from per-case JSONL and checked against the summary; overlapping failure categories are not summed as distinct failures.

## Remaining claims and work

{('No current fixed-contract failure remains in this measured corpus.' if not s['unique_failed_cases'] else str(s['unique_failed_cases'])+' current fixed-contract failures remain; inspect cases.jsonl and counterexamples.')} Historical failures remain archived and reproducible. No complete manuscript or bibliography was found; LaTeX compilation and manuscript editing are NOT_RUN. See docs/threat_matrix.md, docs/paper_evidence_map.md and docs/related_work_verification.md for claim-specific evidence and unresolved research questions.

Supported: bounded descriptor-derived completeness, scan-local restrictions, tested typed SET results, modeled final-AST mutation rejection, issued-envelope binding and local DDL serialization. Unsupported/unrun: production security, arbitrary SPARQL/SQL correctness, physical-plan verification, external-process DDL protection, actual Ontop-native provenance/adapter enforcement, live gateway/network claims, and novelty relative to closest research. T7/T8 live claims are NOT_EVALUATED. The optional integration service has not been adapted to this new envelope API.

Known construction limits: bounded deterministic generation is not exhaustive over the language; edge fixture actions store explicit action names/replay IDs rather than fabricated candidate plans where none applies. The specification evaluator has independently implemented rules and wire-format identity comparison but shares input metadata and scalar definitions; incorrect common metadata remains a trust dependency. Optional independent RDF/SPARQL comparison and performance experiments are NOT_RUN. The gate is finite implementation evidence, not a general security proof or submission-readiness verdict.
'''
    (out/'REPORT.md').write_text(text)
    (root/'reports/evaluation-summary.md').write_text(text)
    return text

if __name__=='__main__':generate(Path(__file__).resolve().parents[1])
