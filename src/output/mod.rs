use crate::{
    engine::AnalysisResult,
    model::{AnalysisSummary, Event, Finding},
    report_format::ReportFormat,
};
use anyhow::{Context, Result};
use std::{fs, path::Path};

pub fn print_summary(s: &AnalysisSummary) {
    println!("\nMAKIBA / LOGLENS — ANALYSIS SUMMARY\n────────────────────────────────────");
    println!(
        "Files inspected : {}\nEvents parsed   : {}\nFindings        : {}",
        s.files,
        s.events,
        s.findings.len()
    );
}
pub fn print_event(e: &Event) {
    let ts = e
        .timestamp
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "timestamp-unknown".into());
    println!("[{:?}] {} | {} | {}", e.severity, ts, e.source, e.message);
}
pub fn print_finding(f: &Finding) {
    println!(
        "\n[{:?}] {} — {} event(s)\n{}",
        f.severity, f.rule, f.count, f.title
    );
    println!("{}", f.description);
    for item in &f.evidence {
        println!("  • {}", item);
    }
}
pub fn print_stats(events: &[Event]) {
    use std::collections::BTreeMap;
    let mut counts = BTreeMap::new();
    for e in events {
        *counts.entry(format!("{:?}", e.severity)).or_insert(0usize) += 1;
    }
    println!("\nSeverity distribution:");
    for (name, count) in counts {
        println!("  {:<12} {}", name, count);
    }
}
pub fn write_report(path: &Path, format: ReportFormat, result: &AnalysisResult) -> Result<()> {
    let content = match format {
        ReportFormat::Json => serde_json::to_string_pretty(
            &serde_json::json!({"summary":&result.summary,"events":&result.events}),
        )?,
        ReportFormat::Csv => {
            let mut w = csv::Writer::from_writer(vec![]);
            for e in &result.events {
                w.serialize(e)?;
            }
            String::from_utf8(w.into_inner()?).context("CSV encoding")?
        }
        ReportFormat::Html => html_report(result),
    };
    fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}
fn html_report(r: &AnalysisResult) -> String {
    let mut rows = String::new();
    for e in &r.events {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{:?}</td><td>{}</td><td>{}</td></tr>",
            escape(&e.timestamp.map(|t| t.to_rfc3339()).unwrap_or_default()),
            e.severity,
            escape(&e.source),
            escape(&e.message)
        ));
    }
    format!("<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>MAKIBA LogLens report</title><style>body{{font:15px system-ui;background:#101216;color:#e8e8e8;margin:3rem}}h1{{color:#d7aa55}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;border-bottom:1px solid #343840;text-align:left}}th{{color:#d7aa55}}</style></head><body><h1>MAKIBA LogLens</h1><p>Files: {} · Events: {} · Findings: {}</p><table><thead><tr><th>Timestamp</th><th>Severity</th><th>Source</th><th>Message</th></tr></thead><tbody>{}</tbody></table></body></html>",r.summary.files,r.summary.events,r.summary.findings.len(),rows)
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
