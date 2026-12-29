# Contributing to log-sentinel

Thanks for helping improve this defensive log-analysis tool. Contributions that
make detections more accurate, parsers more complete, or the CLI easier to
operate in a SOC workflow are especially welcome.

## Development setup

```bash
git clone https://github.com/lq1364889784/log-sentinel.git
cd log-sentinel
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Checks

Run the same commands CI uses before opening a pull request:

```bash
ruff check src tests
pytest
```

The test suite enforces a minimum coverage threshold. New parsers, rule
operators, and output formats should include unit tests.

## Adding a parser

1. Subclass `log_sentinel.parsers.base.Parser`.
2. Implement `sniff()` (confidence score for a sample of lines) and
   `parse_line()`.
3. Register the parser in `log_sentinel.parsers.registry` or call
   `register_parser()` from your own module.
4. Add fixtures under `tests/` that cover valid lines, malformed lines, and
   timestamp variants.

Parsers must never raise on a single bad line. Return `None` and let the
engine count the line as unparsed.

## Adding a detection rule

1. Add a YAML file under `src/log_sentinel/rules/builtin/` (bundled rules) or
   keep custom rules outside the package and pass `--rules`.
2. Include `id`, `title`, `severity`, `mitre_attack`, `logsource`, and
   `detection`.
3. Prefer field modifiers already supported by the engine (`contains`,
   `startswith`, `endswith`, `re`).
4. Add a test that loads the rule and fires it against a small synthetic event
   list. Also add a negative case so the rule does not match benign traffic.

See the README section **Rule format** for the schema.

## Pull requests

- Keep commits focused and messages descriptive.
- Update `CHANGELOG.md` under an unreleased or new version heading.
- Do not commit real production logs, credentials, or customer data. Use the
  documentation address ranges in `samples/` (RFC 5737 TEST-NET).

## Security reports

This project inspects logs; it is not an exploitation framework. If you find a
bug that could cause log-sentinel itself to mishandle untrusted input (for
example a crash on crafted log lines, or HTML injection in the report), please
open a GitHub issue with a minimal reproducer that uses synthetic data.
