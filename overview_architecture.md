# Architecture overview — SaMD-Val-Kit

## Purpose
Generate and manage SaMD validation artefacts for a described device (`SaMDDevice`): IQ/OQ/PQ protocol items, an ISO 14971 risk file, an IEC 62304 lifecycle gap analysis, IMDRF categorisation, an FDA 2023 cybersecurity checklist and an SBOM draft; render an HTML audit report; export executed protocols as JSON for traceability-matrix-dhf. Templates only; not a QMS.

## Data flow
```
SaMDDevice (class, IEC 62304 safety class, flags: AI/ML, PHI, network, EHR)
  -> IQOQPQGenerator -> InstallationQualification / OperationalQualification / PerformanceQualification
       -> ValidationItem list -> ValidationSession (pass/fail/pending counts, pass_rate)
  -> item.mark_passed / mark_failed (tester, evidence ref, deviation)
  -> HTMLReporter(session).generate()/save()            [audit-trail HTML]
  -> evidence.export_evidence(session, rmf, requirement_ids, path) -> ProtocolEvidence JSON
  device -> RiskManagementFile (pre-populated typical risks) | IEC62304LifecycleValidator.gap_analysis
         -> IMDRFCategorizer | SBOMGenerator.generate() -> export_spdx_json
         -> FDACybersecurityChecker(device, sbom).run_automated_checks()
```

## Module map (verified in the tree)
| Path | Role |
|---|---|
| `core.py` | `DeviceClass`, `SoftwareSafetyClass`, `IMDRFCategory`, `RegulatoryPathway`, `ValidationStatus`, `SaMDDevice`, `ValidationItem`, `ValidationSession`, `BlockingStatus` protocol |
| `validators/iq_oq_pq.py` | Three protocol builders plus `IQOQPQGenerator` (`generate_full_package`, `generate_*_only`, `item_count_by_protocol`). A Class II / safety class B example device yields IQ 12, OQ 10, PQ 9 = 31 items (counts depend on device attributes) |
| `standards/iec62304.py` | Safety-class-dependent lifecycle activities, `IEC62304LifecycleValidator` with `gap_analysis` |
| `standards/iso14971.py` | `RiskItem` (severity x probability, acceptability, residual risk), `RiskManagementFile` with typical risks pre-populated |
| `standards/imdrf.py` | `IMDRFCategorizer.categorize` and keyword-based `categorize_from_description` with confidence and `verify_manually` flag |
| `cybersecurity/` | `FDACybersecurityChecker` (checklist, 524B mandatory subset), `SBOMGenerator` (SPDX JSON draft) |
| `reports/html_reporter.py` | Standalone HTML report for a session |
| `evidence.py` | Pydantic v2 `ProtocolEvidence` export; schema `protocol-evidence.schema.json` (`schema_version` 1.0, `source` samd-val-kit) |
| `__main__.py` | CLI: `demo --class`, `version`, `standards` |

## Key decisions (visible in code/history)
- **Zero runtime dependencies** (commits "Drop unused runtime dependencies", dependencies badge); pydantic only behind the `[evidence]` extra.
- **Shared `BlockingStatus` protocol** (2026-09-13): every status enum keeps domain terms but answers "does this block sign-off?" uniformly; documented in `core.py`.
- **Additive evidence export** (PR #1, 2026-09-22): sibling schema, not a `ValidationEvidence` payload, because the toolkit produces no drift/fairness/performance data; absent blocks rather than fabricated ones.
- **Honest classification output**: IMDRF keyword categorisation reports confidence and a manual-verify flag (commit f4e9ccd).
- **Timezone-aware timestamps** via one helper.

## Constraints
Python >= 3.9. Items depend on the device descriptor, so protocol content is generated, not authored per project. Executed records must be stored in an external Part 11 QMS (README disclaimer).

## Known limitations / README drift
- README architecture tree and tests list name files that are absent: `validators/checklist.py`, `validators/lifecycle.py`, `standards/fda.py`, `cybersecurity/iec62443.py`, `templates/*_template.py`, `reports/pdf_reporter.py`, `tests/test_standards.py`, `tests/test_cybersecurity.py`, `docs/cybersecurity_framework.md`. `templates/` holds only `__init__.py`.
- README Quick Start shows `python -m samd_toolkit generate ...` and `package.export_pdf(...)`, `export_html`, `generate_report(...)` PDF usage; the CLI has only `demo`, `version`, `standards`, and a grep finds no `export_pdf` in the package. Only HTML and SPDX JSON outputs were verified.
- README marks Japan/Australia as "in progress" and lists real-world product examples; those are illustrative, not validated.
- traceability-matrix-dhf does not ingest this schema yet (README states a consumer-side adapter is required).
- Tests: `test_validators.py` and `test_evidence.py` only; I did not run them in this environment.

## Regulatory framing (as used by the repo)
README and `docs/regulatory_mapping.md` map the toolkit to FDA 21 CFR 820/11, IEC 62304:2006+AMD1:2015, ISO 14971:2019, IMDRF N10/N12/N23, FDA 2023 cyber guidance and EU MDR. The README disclaimer table limits claims: templates, drafts and reports, not execution, submission or Part 11 storage.
