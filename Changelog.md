# Changelog — SaMD-Val-Kit

All notable changes. Dates are commit dates from git history; format follows [Keep a Changelog](https://keepachangelog.com/). No tagged releases exist; `setup.py` declares version 0.1.0.

## [Unreleased]
- Docs: add `CLAUDE.md`, `overview_architecture.md`, this changelog (branch `docs/standard-docs`).

## 2026-09-22
### Added
- `samd_toolkit/evidence.py` and `protocol-evidence.schema.json`: additive `ProtocolEvidence` JSON export (`export_evidence`) of an executed IQ/OQ/PQ session and optional ISO 14971 summary, for traceability-matrix-dhf. Optional `[evidence]` extra (pydantic v2). Tests in `tests/test_evidence.py`. (PR #1, 3e0071e)

## 2026-09-13
### Added
- Shared `BlockingStatus` protocol across `ValidationStatus`, `CyberControlStatus` and `RiskAcceptability` (239f83c).
- Zero-dependencies badge in README (972dc18).
### Changed
- Dropped unused runtime dependencies; added `.gitignore` (0edf547).
### Fixed
- CI triggers on `master`; code passes black and flake8; CI badge added (7390a15).

## 2026-09-06
### Added
- MIT license (a76cd65, 0a86ed5).

## 2026-05-16
### Changed
- Bug fixes, expanded tests and enhancements across the toolkit (f4e9ccd): UTC-aware timestamps via `_utcnow()`; `mark_passed`/`mark_failed` reject empty tester or trivial result; ISO 14971 risk-matrix lookup raises `ValueError` on out-of-range keys instead of returning UNACCEPTABLE; tests 33 -> 66 per the commit message; `setup.py` opens README as UTF-8 (Windows build crash); activity-level `gap_analysis()` and `list_activity_ids()` / `describe_item_selection()` in `iec62304.py`; confidence score and `verify_manually` flag on IMDRF results; `categorize_from_description()` signal strength; SBOM and ISO 14971 fixes; expanded README disclaimer (does / does-NOT table, QMS integration requirement); CI and `setup.py` updates.

## 2026-03-18
### Added
- Initial commit: SaMD toolkit for IQ/OQ/PQ validation (4393fab).
