mod cli;
mod engine;
mod model;
mod output;
mod parsers;
mod report_format;
mod storage;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_target(false)
        .without_time()
        .init();

    let args = cli::Args::parse();

    if let Some(command) = args.command {
        cli::run(command).await?;
    } else {
        cli::print_banner();

        use clap::CommandFactory;
        cli::Args::command().print_help()?;
        println!();
    }

    Ok(())
}
