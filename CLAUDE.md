# CLAUDE.md — SaMD-Val-Kit (samd_toolkit)

Python toolkit that generates IQ/OQ/PQ validation protocol templates, ISO 14971 risk files, IEC 62304 lifecycle checklists, IMDRF categorisation, FDA 2023 cybersecurity checklists and an SPDX SBOM draft for a Software as a Medical Device. It produces **templates, not validated records**. See `README.md`, `overview_architecture.md`, `docs/regulatory_mapping.md`.

## Claude role
**Reviewer / maintainer only.** No runtime Claude call.
- NEVER: claim the toolkit is a validated QMS or that output is regulatory-ready; the README disclaimer ("generates templates... not a validated QMS") is the governing statement.
- NEVER: present a `Not Started` item as objective evidence. `export_evidence()` carries recorded status only.
- NEVER: commit generated reports, real device data or secrets.
- Do not trust the README architecture tree or Quick Start as a code map: it lists modules and a `generate` CLI subcommand that do not exist (see overview). Verify against the code.

## Commands
```
pip install -e ".[dev]"            # pytest, black, mypy, flake8, pydantic>=2,<3, jsonschema
pytest tests/ -v --tb=short --cov=samd_toolkit --cov-report=term-missing --cov-fail-under=80
black --check samd_toolkit/ tests/ examples/
flake8 samd_toolkit/ --max-line-length=120 --ignore=E501,E704
mypy samd_toolkit/ --ignore-missing-imports --no-strict-optional
bandit -r samd_toolkit/ -ll -q
python -m samd_toolkit demo --class I|II|III|all     # also: version, standards
```
CI (`.github/workflows/ci.yml`, branch `master`): tests on Python 3.9-3.12 with 80% coverage gate, black/flake8, mypy, bandit, a demo smoke job running the three examples, and a dependency scan that is non-blocking (`|| true`).

## Layout
`samd_toolkit/core.py` (enums, `SaMDDevice`, `ValidationItem`, `ValidationSession`, `BlockingStatus`) · `validators/iq_oq_pq.py` · `standards/` (`iec62304`, `iso14971`, `imdrf`) · `cybersecurity/` (`fda_cyber`, `sbom`) · `reports/html_reporter.py` · `evidence.py` + `protocol-evidence.schema.json` · `examples/` (3 class demos) · `tests/` (`test_validators.py`, `test_evidence.py`).

## Conventions
- Core is standard-library only (`install_requires=[]`); pydantic is an optional extra (`[evidence]`) used only by `evidence.py`. Keep it that way.
- Each domain keeps its own status enum with the auditor's vocabulary (e.g. ALARP) and implements the shared `BlockingStatus` protocol (`is_blocking`).
- Timestamps come from `core._utcnow()` (tz-aware UTC).
- Evidence export is additive: it reads sessions and must not mutate them.
- Pydantic v2 with `extra` forbidden on the evidence models; JSON written as UTF-8 via `pathlib.Path`.
- Black formatting; max line length 120 for flake8.
- Python floor is 3.9 (`from __future__ import annotations` used); do not use 3.10-only syntax.

## Regulatory language
Standards named in code and docs (21 CFR 820/11, IEC 62304, ISO 14971, IMDRF, IEC 62443, FD&C 524B) are the reference frame for templates, not a compliance claim. Executed protocols must live in a Part 11-compliant QMS per the README disclaimer.
