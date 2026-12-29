# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-29

### Added

- Command-line scanner for Linux authentication logs (`auth.log`, `secure`) and
  Nginx/Apache combined (and common) access logs.
- Pluggable parser registry so additional log formats can be added without
  changing the detection engine.
- Sigma-inspired YAML detection rules with a bundled default set covering SSH
  brute force, successful login after failures, invalid-user enumeration,
  suspicious sudo, web injection and traversal, scanner user-agents, and
  directory brute forcing.
- Alerts with severity levels and MITRE ATT&CK technique IDs.
- Colored terminal summary, JSON export, CSV export, and a self-contained HTML
  report.
- Top attacking IP summary and optional follow/tail mode for live files.
- Sample logs under `samples/` for an immediate offline demo.
- Pytest suite, Ruff linting, and GitHub Actions CI.
