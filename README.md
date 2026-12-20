# Access Control for Virtual Knowledge Graphs: Fail-Closed Authorization Checking of Restricted Query Plans

Research artifact, version 1.0, for the paper of the same title. Author: Venkata Phani Patelkhana ([ORCID 0009-0007-3757-7785](https://orcid.org/0009-0007-3757-7785)).

This artifact reproduces a bounded, typed, SET-valued authorization-checking audit and preserves the earlier failing audit. The checker, descriptors, synthetic fixtures, oracle, expected decisions, and archived input records were copied without modification. `release/unchanged-inputs.sha256.json` records the hashes of all 49 copied inputs. The original working project was not modified.

## Requirements

- Python 3.12 with the standard `venv` and `sqlite3` modules and a linked SQLite build supporting the operations exercised by the audit. This release was tested with Python **3.12.14**, SQLite **3.53.4**, sqlite3 module **2.6.0**, on **macOS 27.2.1**. The paper's macOS 15.2 differs from this run; Python and SQLite versions match.
- **No third-party Python packages are required for the three commands below.** A fresh venv with no installed distributions was used. No pip installation was performed.
- **The unchanged `reconciliation.run_all` also requires a real Docker CLI executable on PATH.** It calls `docker info` and `docker compose version` to record readiness. It does not start or build containers. A running daemon or working Compose v2 is not required for the core audit to complete, but an absent Docker executable raises `FileNotFoundError`. This external executable requirement means the whole orchestrator is not Python-only, although its Python dependencies are standard-library-only. The existing Docker 19.03.13 client was used; no Docker installation or code change was made.

The optional historical service source under `history/spec4-original/integration/` imports Psycopg and describes other service dependencies. Those services are not imported or executed by the three commands, and no native Ontop experiment is included in this release.

## Reproduce

From this directory, create and activate a fresh environment:

```bash
python3.12 -m venv --without-pip .venv
. .venv/bin/activate
```

Ensure the installed Docker CLI is on PATH. On the reproduction host its existing location was `/Applications/Docker.app/Contents/Resources/bin`; that directory was added to PATH for the commands. This is an environment configuration, not a code edit. Do not substitute a mock Docker executable.

Run exactly:

```bash
python3.12 -m reconciliation.run_all
python3.12 -m reconciliation.audit
python3.12 -m reconciliation.audit --case edge:fixed_optimizer_m2_restriction
```

All three commands exited **0** for this release. Complete combined stdout/stderr for the commands is in `release/logs/01.log`, `02.log`, and `03.log`, respectively. These three top-level logs are unmodified. `release/commands.json` records arguments, exit codes and elapsed times. `release/environment.json` records the actual environment; local interpreter prefixes are replaced by portable placeholders for publication.

1. `run_all` runs the reconciled audit, safe demo, ten local security unit tests, 46 archived unit tests, archived generated audit and archived demo, then records Docker readiness and renders a report. The archived generated audit's subprocess exit **1** is expected: its **402 failed expectations** are intentionally reproduced, not repaired or reclassified as passes. The overall orchestrator exits 0 when the required local gates and historical preservation checks succeed. Docker readiness errors are reported separately and do not establish live integration.
2. `audit` reruns the reconciled audit and replaces its `cases.jsonl` and `summary.json`. It does not rerun the archived suite or refresh `run_all`'s report/manifest.
3. The targeted replay writes `replay-cases.jsonl` and `replay-summary.json`. Its nested `details.candidate` and `details.final` show M2 losing its immediate restriction; `details.decision.reason` is `MISSING_RESTRICTION` and protected SELECTs are zero.

The artifact includes a release-time integrity manifest because running all three commands sequentially changes the files referenced by the earlier `run_all` manifest. Publication-only path normalization and metadata rehashing are documented in `release/metadata-normalization.json`. These are not checker changes. Future reruns will generate fresh local paths/timestamps and overwrite reports; the distributed byte hashes describe this release, not arbitrary reruns.

## Expected results

| Reconciled suite | Cases | ACCEPT | REJECT | ERROR |
|---|---:|---:|---:|---:|
| Primary contract | 293 | 255 | 37 | 1 |
| Final validation | 3,601 | 500 | 2,901 | 200 |
| Unsupported requests | 200 | 0 | 200 | 0 |
| **Total (`vkg-set-1`)** | **4,094** | **755** | **3,138** | **201** |

All expectations pass. ERROR decisions are expected in deliberately injected fault cases; they are not silently skipped failures. Additional checks:

- **853** protected-table SELECTs, **0** reads after rejection, **0** reads after binding failure.
- **206** accepted cases have different diagnostic bag/set cardinalities. SET is the implemented contract; these are not correctness failures.
- Targeted M2 replay: the restriction is actually removed; **REJECT / MISSING_RESTRICTION**; **0** protected SELECTs.
- No unexpected/unauthorized result, missing authorized result, or oracle mismatch was observed in this finite reconciled corpus.

Every requested paper number matched. See `release/verification.json` for expected/observed comparisons, independent per-case aggregation, replay-tree inspection, and historical signature checks. Audit wall time is not query latency.

## Two distinct audits

**Reconciled audit — `vkg-set-1`:** `reconciliation/`, the current restricted implementation in `vkg_coverage/restricted.py`, and `reports/reconciliation/`. It has **4,094 cases, zero failed expectations**. Mandatory final AST validation follows modeled transformations; execution uses an issued immutable envelope.

**Archived audit — `spec4-audit-1`:** `history/spec4-original/`. The generator declares this version in `generated/run.py`. It has **3,612 cases and 402 failed expectations**. The original code/config files named by its manifest and all its original machine-readable cases/failures/replay records are preserved byte-for-byte in `preserved-reports/generated/`. The rerun in `reports/reconciliation/historical-rerun/generated/` reproduces original case IDs, seeds and failure signatures. Historical failures are never included in reconciled pass totals. The archived expected failures are available in `failures.json`; they were not deleted.

## Directory layout and output files

```text
README.md, LICENSE, CITATION.cff
compose.yaml, run_checks.py
reconciliation/               unchanged audit, reference evaluator, witnesses, runner, reporter
vkg_coverage/                 current implementation, immutable fixtures, safe and legacy APIs
integration/                  two standard-library local security test/helper modules
                              (not a deployable service stack)
tests/                        original local regression tests using the legacy API
docs/                         contract, threat matrix, reconciliation/evidence notes
history/spec4-original/       original sources/configs + preserved machine-readable audit
reports/
  evaluation-summary.md       run_all's measured report, with local paths normalized
  reconciliation/
    cases.jsonl               4,094 current per-case records, byte-identical across runs 1 and 2
    summary.json              suite/decision totals, metrics, environment, bounds, source hashes
    replay-cases.jsonl         one targeted M2 case, including mutation witness and decision
    replay-summary.json       targeted replay totals and read counts
    manifest.json             runner commands/statuses plus release-time hash refresh annotation
    evidence-index.json       report pointer and documentation hashes
    REPORT.md                 report generated by run_all (command 1, not command 2)
    *-stdout.txt,*-stderr.txt  newly generated component evidence; path-only normalization
    historical-rerun/         separately rerun legacy evidence, including its expected failures
release/
  logs/01.log,02.log,03.log    complete, unchanged output of the three requested commands
  commands.json              actual argument lists, exit codes and elapsed times
  environment.json           actual versions and fresh-venv evidence
  verification.json          checks against all paper numbers
  unchanged-inputs.sha256.json  hashes of the 49 byte-preserved inputs
  source-hash-checks.json     current and historical source/config integrity verification
  metadata-normalization.json  publication-only metadata changes and pre/post hashes
  inventory.json,INVENTORY.md inventory, exclusions and dependency findings
  original-project-tree.txt  full original file list (names only)
  excluded-files.txt         files omitted from the original working project
  final-file-list.txt        every file in this release
  SHA256SUMS                 checksums of release files (excluding itself)
```

`compose.yaml` is retained unchanged because `run_all` hashes it; the current `integration/` deliberately contains only the two modules needed by the local tests, so that top-level Compose configuration is not a complete deployment. The archived integration source/configuration is retained only to satisfy its historical source manifest. The current `docs/` and generated report describe broader development history and may mention intermediate runs or assurance work intentionally excluded from this audit-only release; `release/excluded-files.txt` identifies the omissions. The README and release verification describe this artifact's scope.

Fixtures are immutable constants in `vkg_coverage/restricted.py`, with independent record evaluation in `reconciliation/reference.py`. Archived fixtures are in the archived `vkg_coverage/core.py`; its independent oracle is in `generated/oracle.py`. No external fixture database is needed. SQLite fixture databases are created in memory at runtime.

## Public-release hygiene

No private TLS keys, local `.env`, virtualenv, bytecode, intermediate ZIPs, unrelated assurance experiments, editor files, or pre-existing local logs are distributed. The original project was untouched. Newly requested reproduction logs and component evidence are retained; personal paths in generated metadata/component diagnostics are normalized with no changes to decisions, tuples, metrics, fixtures, source, or expected results. All JSONL case records and all 49 copied source/data inputs remain byte-for-byte unchanged.

Literal `fixture-a`/`fixture-ab`, the unit-test key `secret`, and archived fixture database passwords are public synthetic test inputs, not live deployment credentials. They remain unchanged for reproducibility and must never be used as production credentials. No email address was supplied for the author, so none was invented. No DOI or repository URL has been fabricated; Zenodo can assign the DOI on deposit.

## Limitations

This is finite evidence about synthetic typed plans and a restricted SET profile. It does not parse arbitrary SPARQL, inspect or authorize native Ontop plans, verify arbitrary emitted SQL, establish live gateway/network security, or prove production security. The SQL compiler/database and declared metadata remain trusted. Cross-process DDL, universal source-fact nonparticipation and production performance are not established. Ten local context tests are not live Envoy/Ontop evidence. This release adds no checker capability and makes no paper submission-readiness claim.

Licensed under MIT; see `LICENSE`. Citation metadata is in `CITATION.cff`.
