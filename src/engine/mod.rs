use crate::{
    model::{AnalysisSummary, Event, Finding, Severity},
    parsers,
};
use anyhow::Result;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct AnalysisResult {
    pub summary: AnalysisSummary,
    pub events: Vec<Event>,
}

pub async fn analyze_path(
    path: &Path,
    recursive: bool,
    max_files: usize,
) -> Result<AnalysisResult> {
    if !path.exists() {
        anyhow::bail!("input does not exist: {}", path.display());
    }
    let files: Vec<PathBuf> = if path.is_file() {
        vec![path.to_path_buf()]
    } else {
        let walker = WalkDir::new(path)
            .follow_links(false)
            .max_depth(if recursive { usize::MAX } else { 1 });
        walker
            .into_iter()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .filter(|p| is_candidate(p))
            .take(if max_files == 0 {
                usize::MAX
            } else {
                max_files
            })
            .collect()
    };
    let mut events = Vec::new();
    let mut parsed = 0usize;
    for file in &files {
        match parsers::parse_file(file) {
            Ok(batch) => {
                parsed += batch.events.len();
                events.extend(batch.events);
            }
            Err(err) => {
                tracing::warn!(file=%file.display(), error=%err, "skipping unreadable or unsupported file")
            }
        }
    }
    let unparsed = events.len().saturating_sub(parsed);
    let findings = detect_findings(&events);
    let summary = AnalysisSummary {
        files: files.len(),
        events: events.len(),
        parsed,
        unparsed,
        findings,
    };
    Ok(AnalysisResult { summary, events })
}

fn is_candidate(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        return matches!(
            ext.to_ascii_lowercase().as_str(),
            "log" | "txt" | "json" | "jsonl" | "ndjson"
        );
    }
    true
}

pub struct FilteredResult {
    pub summary: AnalysisSummary,
    pub events: Vec<Event>,
}
pub fn filter_summary(result: AnalysisResult, min_rank: Option<u8>) -> FilteredResult {
    let events: Vec<Event> = result
        .events
        .into_iter()
        .filter(|e| min_rank.map(|r| e.severity.rank() >= r).unwrap_or(true))
        .collect();
    let findings = detect_findings(&events);
    let summary = AnalysisSummary {
        files: result.summary.files,
        events: events.len(),
        parsed: events.len(),
        unparsed: 0,
        findings,
    };
    FilteredResult { summary, events }
}

fn detect_findings(events: &[Event]) -> Vec<Finding> {
    let failures: Vec<&Event> = events
        .iter()
        .filter(|e| {
            let m = e.message.to_lowercase();
            [
                "authentication failed",
                "failed password",
                "login failed",
                "invalid user",
                "permission denied",
            ]
            .iter()
            .any(|needle| m.contains(needle))
        })
        .collect();
    let mut findings = Vec::new();
    if !failures.is_empty() {
        let mut evidence = Vec::new();
        for e in failures.iter().take(5) {
            evidence.push(format!(
                "{}: {}",
                e.source,
                e.message.chars().take(180).collect::<String>()
            ));
        }
        findings.push(Finding { rule:"AUTH-001".into(), severity:Severity::Warning, title:"Authentication or access failures observed".into(), description:"One or more messages match common authentication/access failure phrases. This is an investigative lead, not proof of malicious activity.".into(), count:failures.len(), first_seen:failures.iter().filter_map(|e|e.timestamp).min(), last_seen:failures.iter().filter_map(|e|e.timestamp).max(), evidence });
    }
    let errors = events
        .iter()
        .filter(|e| matches!(e.severity, Severity::Error | Severity::Critical))
        .count();
    if errors >= 10 {
        findings.push(Finding { rule:"OPS-001".into(), severity:Severity::Error, title:"Elevated error volume".into(), description:"At least ten error/critical events were observed in the analyzed input. Review the timeline and source distribution.".into(), count:errors, first_seen:None,last_seen:None,evidence:vec!["Threshold: 10 error or critical events".into()] });
    }
    findings
}
