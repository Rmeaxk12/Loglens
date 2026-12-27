use crate::model::{Event, Severity};
use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

pub struct ParsedBatch {
    pub format: String,
    pub events: Vec<Event>,
}

pub fn parse_file(path: &Path) -> Result<ParsedBatch> {
    let content =
        fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut events = Vec::new();
    let mut detected = "text";
    for (index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let parsed =
            parse_json_line(line, path, index).or_else(|| parse_syslog_line(line, path, index));
        let event = match parsed {
            Some((format, event)) => {
                detected = format;
                event
            }
            None => text_event(line, path, index),
        };
        events.push(event);
    }
    Ok(ParsedBatch {
        format: detected.into(),
        events,
    })
}

fn id_for(path: &Path, index: usize, raw: &str) -> String {
    let mut h = Sha256::new();
    h.update(path.to_string_lossy().as_bytes());
    h.update(index.to_le_bytes());
    h.update(raw.as_bytes());
    hex::encode(&h.finalize()[..8])
}
fn parse_json_line(line: &str, path: &Path, index: usize) -> Option<(&'static str, Event)> {
    let v: Value = serde_json::from_str(line).ok()?;
    let message =
        string_field(&v, &["message", "msg", "event", "log"]).unwrap_or_else(|| line.to_string());
    let severity = string_field(&v, &["level", "severity", "priority"])
        .map(|s| Severity::parse(&s))
        .unwrap_or(Severity::Unknown);
    let timestamp =
        string_field(&v, &["timestamp", "time", "@timestamp", "ts"]).and_then(parse_timestamp);
    let host = string_field(&v, &["host", "hostname", "computer"]);
    let process = string_field(&v, &["process", "app", "program", "service"]);
    Some((
        "json",
        Event {
            id: id_for(path, index, line),
            timestamp,
            source: path.display().to_string(),
            severity,
            host,
            process,
            message,
            raw: line.into(),
            format: "json".into(),
        },
    ))
}
fn string_field(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        v.get(*k).and_then(|x| {
            x.as_str()
                .map(str::to_owned)
                .or_else(|| x.as_i64().map(|n| n.to_string()))
        })
    })
}
fn parse_syslog_line(line: &str, path: &Path, index: usize) -> Option<(&'static str, Event)> {
    let re = regex::Regex::new(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[\d+\])?:\s*(.*)$",
    )
    .ok()?;
    let c = re.captures(line)?;
    let ts = c
        .get(1)
        .and_then(|m| {
            NaiveDateTime::parse_from_str(
                &format!("{} {}", Utc::now().format("%Y"), m.as_str()),
                "%Y %b %e %H:%M:%S",
            )
            .ok()
        })
        .map(|n| DateTime::<Utc>::from_naive_utc_and_offset(n, Utc));
    let message = c.get(4)?.as_str().to_string();
    let lower = message.to_lowercase();
    let severity = if lower.contains("failed") || lower.contains("denied") {
        Severity::Warning
    } else if lower.contains("error") {
        Severity::Error
    } else {
        Severity::Unknown
    };
    Some((
        "syslog",
        Event {
            id: id_for(path, index, line),
            timestamp: ts,
            source: path.display().to_string(),
            severity,
            host: c.get(2).map(|m| m.as_str().into()),
            process: c.get(3).map(|m| m.as_str().into()),
            message,
            raw: line.into(),
            format: "syslog".into(),
        },
    ))
}
fn text_event(line: &str, path: &Path, index: usize) -> Event {
    let lower = line.to_lowercase();
    let severity = if lower.contains("critical") || lower.contains("fatal") {
        Severity::Critical
    } else if lower.contains("error") {
        Severity::Error
    } else if lower.contains("warn") {
        Severity::Warning
    } else if lower.contains("info") {
        Severity::Info
    } else {
        Severity::Unknown
    };
    Event {
        id: id_for(path, index, line),
        timestamp: None,
        source: path.display().to_string(),
        severity,
        host: None,
        process: None,
        message: line.into(),
        raw: line.into(),
        format: "text".into(),
    }
}
pub fn parse_timestamp(value: String) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(&value) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(n) = NaiveDateTime::parse_from_str(&value, "%Y-%m-%d %H:%M:%S") {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(n, Utc));
    }
    None
}
