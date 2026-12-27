# MAKIBA LogLens

**Log Intelligence & Incident Investigation CLI** — a local-first Rust tool for parsing, searching, analyzing, and reporting on application and system logs.

> LogLens is an investigation aid, not an automated incident verdict. Pattern matches are leads that require human validation.

## Features

- JSON Lines, common syslog-style lines, and plain-text ingestion
- Stable event IDs derived from source path, line index, and raw content
- Unified event model with timestamps, severity, host, process, source, and raw evidence
- Search by literal text or regular expression
- Authentication/access-failure pattern detection and elevated error-volume detection
- Chronological timelines and severity statistics
- JSON, CSV, and standalone HTML reports
- Optional SQLite persistence with idempotent event inserts
- Recursive directory ingestion, file limits, and severity filtering
- Source logs are opened read-only and never modified

## Requirements

- Rust stable toolchain (edition 2021)
- Linux, macOS, or Windows (SQLite is bundled by the `rusqlite` feature)

Install Rust using [rustup](https://rustup.rs), then:

```bash
git clone https://github.com/Rmeaxk12/Loglens.git
cd makiba-loglens
cargo test
cargo build --release
```

Install the binary into `/usr/local/bin`:

```bash
sudo ./install.sh
```

Or run locally with `cargo run -- <command>`.

## Quick start

```bash
# Help and version
loglens --help
loglens version

# Analyze one file or a directory
loglens analyze /var/log/auth.log
loglens analyze ./logs --recursive

# Search literal text or a regular expression
loglens search ./logs "authentication failed"
loglens search ./logs "failed password|invalid user" --regex

# Detection, timeline, and statistics
loglens detect ./logs
loglens timeline ./logs
loglens stats ./logs

# Inspect one file and export reports
loglens inspect ./examples/sample.jsonl
loglens report ./examples --format json --output report.json
loglens report ./examples --format csv --output report.csv
loglens report ./examples --format html --output report.html

# Persist parsed events in SQLite
loglens analyze ./logs --database investigation.db
```

## Command reference

| Command | Purpose |
|---|---|
| `analyze INPUT` | Parse input and show findings |
| `detect INPUT` | Run built-in detection rules |
| `search INPUT QUERY` | Search messages; add `--regex` for regex |
| `timeline INPUT` | Print events in timestamp order |
| `stats INPUT` | Summary and severity distribution |
| `report INPUT --format FORMAT --output FILE` | Export JSON, CSV, or HTML |
| `inspect FILE` | Identify format and preview first event |
| `version` | Version information |
| `tui` | Reserved extension point; not implemented in v0.1.0 |

`INPUT` can be a single file or a directory. Directory ingestion is recursive by default. Candidate extensions include `.log`, `.txt`, `.json`, `.jsonl`, and `.ndjson`; extensionless files are also considered.

## Detection rules

| Rule | Trigger | Interpretation |
|---|---|---|
| `AUTH-001` | Common authentication/access failure phrases | Investigative lead; not proof of attack |
| `OPS-001` | 10 or more error/critical events | Elevated error volume worth reviewing |

These initial rules are intentionally transparent and conservative. They do not infer attacker identity, attribute IP addresses, or claim compromise.

## Architecture

```text
src/
├── main.rs             # process entry point
├── lib.rs              # public modules for integration tests
├── cli/                # Clap command model and dispatch
├── model.rs            # normalized Event, Finding, Severity
├── parsers/            # JSONL, syslog-like, and text parsing
├── engine/             # ingestion orchestration and detection rules
├── output/             # terminal presentation and report exporters
└── storage/             # SQLite persistence
```

Data flow: **input → parser → normalized events → detection → terminal/report/SQLite**.

## Evidence handling and limitations

- Input files are read-only. Reports and databases are written only to explicitly supplied destinations.
- Event IDs are deterministic for the same path, line index, and raw line; moving a file changes IDs.
- The syslog parser handles a common traditional format, not every RFC 3164/5424 variant.
- Plain text timestamps are not guessed. JSON timestamps support RFC 3339 and `YYYY-MM-DD HH:MM:SS`.
- Directory traversal does not follow symbolic links.
- This initial release processes files sequentially. Very large files are currently read into memory; streaming and bounded parallel ingestion are planned.
- HTML output escapes log-derived text before rendering.
- SQLite stores normalized event fields; it is an optional local cache, not a chain-of-custody system.

## Roadmap

- Streaming parsers for large files and stdin
- Configurable detection rules and severity mapping
- Better RFC 3164/5424 and journald ingestion
- Time-window correlation and source grouping
- Interactive Ratatui investigation interface
- Signed evidence manifests and reproducible case bundles

## License

MIT. See [LICENSE](LICENSE).
