use anyhow::{bail, Context, Result};
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

use crate::report_format::ReportFormat;
use crate::{engine, output, storage};

#[derive(Debug, Parser)]
#[command(name="loglens", version, about="MAKIBA LogLens — local-first log intelligence", long_about=None)]
#[command(arg_required_else_help = false)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Analyze log files and generate security/operational findings
    Analyze(InputArgs),
    /// Search normalized event messages
    Search(SearchArgs),
    /// Detect repeated failures and suspicious event patterns
    Detect(InputArgs),
    /// Reconstruct an ordered event timeline
    Timeline(InputArgs),
    /// Show event counts, severity distribution, and sources
    Stats(InputArgs),
    /// Export an analysis as JSON, CSV, or HTML
    Report(ReportArgs),
    /// Inspect a single log file and identify its format
    Inspect(InspectArgs),
    /// Open an interactive terminal view (planned extension point)
    Tui,
    /// Show version and build information
    Version,
}

#[derive(Debug, ClapArgs)]
pub struct InputArgs {
    /// File or directory to analyze
    pub input: PathBuf,
    /// Include files recursively when input is a directory
    #[arg(long, default_value_t = true, action=clap::ArgAction::Set)]
    pub recursive: bool,
    /// Only include events at or above this severity
    #[arg(long, value_enum)]
    pub min_severity: Option<SeverityArg>,
    /// Optional SQLite database path for persistence
    #[arg(long)]
    pub database: Option<PathBuf>,
    /// Maximum number of files to process (0 means unlimited)
    #[arg(long, default_value_t = 0)]
    pub max_files: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeverityArg {
    Trace,
    Debug,
    Info,
    Notice,
    Warning,
    Error,
    Critical,
}
impl SeverityArg {
    pub fn rank(self) -> u8 {
        match self {
            Self::Trace => 0,
            Self::Debug => 1,
            Self::Info => 2,
            Self::Notice => 3,
            Self::Warning => 4,
            Self::Error => 5,
            Self::Critical => 6,
        }
    }
}

#[derive(Debug, ClapArgs)]
pub struct SearchArgs {
    pub input: PathBuf,
    pub query: String,
    #[arg(long)]
    pub regex: bool,
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
}
#[derive(Debug, ClapArgs)]
pub struct ReportArgs {
    pub input: PathBuf,
    #[arg(long, value_enum, default_value = "json")]
    pub format: ReportFormat,
    #[arg(short, long)]
    pub output: PathBuf,
}
#[derive(Debug, ClapArgs)]
pub struct InspectArgs {
    pub input: PathBuf,
}

pub fn print_banner() {
    println!("\n  MAKIBA / LOGLENS\n  Log Intelligence & Incident Investigation\n");
}

pub async fn run(command: Command) -> Result<()> {
    match command {
        Command::Analyze(args) | Command::Detect(args) => {
            let result = engine::analyze_path(&args.input, args.recursive, args.max_files).await?;
            let summary = engine::filter_summary(result, args.min_severity.map(|s| s.rank()));
            if let Some(db) = args.database { storage::save_events(&db, &summary.events)?; }
            output::print_summary(&summary.summary);
            for finding in &summary.summary.findings { output::print_finding(finding); }
        }
        Command::Timeline(args) => {
            let result = engine::analyze_path(&args.input, args.recursive, args.max_files).await?;
            let mut events = result.events;
            events.sort_by_key(|e| e.timestamp);
            for event in events { output::print_event(&event); }
        }
        Command::Stats(args) => {
            let result = engine::analyze_path(&args.input, args.recursive, args.max_files).await?;
            output::print_summary(&result.summary);
            output::print_stats(&result.events);
        }
        Command::Search(args) => {
            let result = engine::analyze_path(&args.input, true, 0).await?;
            let matcher = if args.regex { Some(regex::Regex::new(&args.query).context("invalid regular expression")?) } else { None };
            let mut shown = 0;
            for event in result.events {
                let matched = matcher.as_ref().map(|r| r.is_match(&event.message)).unwrap_or_else(|| event.message.to_lowercase().contains(&args.query.to_lowercase()));
                if matched { output::print_event(&event); shown += 1; if shown >= args.limit { break; } }
            }
            println!("\n{} matching event(s) shown", shown);
        }
        Command::Report(args) => {
            let result = engine::analyze_path(&args.input, true, 0).await?;
            output::write_report(&args.output, args.format, &result)?;
            println!("Report written to {}", args.output.display());
        }
        Command::Inspect(args) => {
            let parsed = crate::parsers::parse_file(&args.input)?;
            println!("File: {}\nDetected format: {}\nEvents parsed: {}\n", args.input.display(), parsed.format, parsed.events.len());
            if let Some(first) = parsed.events.first() { output::print_event(first); }
        }
        Command::Tui => bail!("The interactive TUI is reserved for a future release. Use `loglens --help` for available commands."),
        Command::Version => println!("MAKIBA LogLens {} | Rust | local-first", env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}
