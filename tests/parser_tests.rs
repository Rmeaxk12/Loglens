use makiba_loglens::parsers;
use std::io::Write;
#[test]
fn parses_json_event() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(f,"{{\"timestamp\":\"2026-12-27T10:00:00Z\",\"level\":\"error\",\"message\":\"disk unavailable\"}}").unwrap();
    let batch = parsers::parse_file(f.path()).unwrap();
    assert_eq!(batch.events.len(), 1);
    assert_eq!(batch.events[0].message, "disk unavailable");
}
#[test]
fn parses_plain_text() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(f, "WARNING: authentication failed").unwrap();
    let batch = parsers::parse_file(f.path()).unwrap();
    assert_eq!(
        batch.events[0].severity,
        makiba_loglens::model::Severity::Warning
    );
}
