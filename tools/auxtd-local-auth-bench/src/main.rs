use anyhow::{bail, Result};
use clap::{Parser, ValueEnum};

mod http_mode;
mod protocol;
mod servtd_mode;
mod stats;

use http_mode::run_http_mode;
use servtd_mode::run_servtd_mode;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Http,
    Servtd,
    Both,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum SyncMode {
    Polling,
    Doorbell,
}

#[derive(Debug, Parser)]
#[command(about = "AzCVMEmu single-shot local AuxTD verification and key delivery")]
struct Config {
    /// Single-shot mode to run.
    #[arg(long, value_enum, default_value_t = Mode::Both)]
    mode: Mode,

    /// Synchronization strategy for servtd mode.
    #[arg(long, value_enum, default_value_t = SyncMode::Doorbell)]
    sync: SyncMode,

    /// Mock TDREPORT size in bytes. Must be at least 64 and a multiple of 8.
    #[arg(long, default_value_t = protocol::DEFAULT_REPORT_BYTES)]
    report_bytes: usize,

    /// Mock secret size in bytes. Must be a multiple of 8 for servtd field encoding.
    #[arg(long, default_value_t = protocol::DEFAULT_SECRET_BYTES)]
    secret_bytes: usize,

    /// Protected communication buffer capacity in bytes. Enables servtd buffer-sizing mode.
    #[arg(long)]
    buffer_bytes: Option<usize>,

    /// Measurement duration in seconds for buffer-sizing mode.
    #[arg(long, default_value_t = 60)]
    duration_sec: u64,

    /// Target request arrival rate for buffer-sizing mode.
    #[arg(long)]
    arrival_rate: Option<f64>,
}

fn main() -> Result<()> {
    let config = Config::parse();
    validate_config(&config)?;

    if matches!(config.mode, Mode::Http | Mode::Both) {
        eprintln!("[mode] http");
        run_http_mode(config.report_bytes, config.secret_bytes)?;
    }
    if matches!(config.mode, Mode::Servtd | Mode::Both) {
        eprintln!("[mode] servtd:{:?}", config.sync);
        run_servtd_mode(
            config.report_bytes,
            config.secret_bytes,
            config.sync,
            config.buffer_bytes,
            config.duration_sec,
            config.arrival_rate,
        )?;
    }

    Ok(())
}

fn validate_config(config: &Config) -> Result<()> {
    if config.report_bytes < protocol::REPORTDATA_BYTES {
        bail!(
            "--report-bytes must be at least {}",
            protocol::REPORTDATA_BYTES
        );
    }
    if config.report_bytes % 8 != 0 {
        bail!("--report-bytes must be a multiple of 8");
    }
    if config.report_bytes > protocol::MAX_REPORT_BYTES {
        bail!("--report-bytes must be <= {}", protocol::MAX_REPORT_BYTES);
    }
    if config.secret_bytes == 0 {
        bail!("--secret-bytes must be greater than 0");
    }
    if config.secret_bytes % 8 != 0 {
        bail!("--secret-bytes must be a multiple of 8");
    }
    if config.secret_bytes > protocol::MAX_SECRET_BYTES {
        bail!("--secret-bytes must be <= {}", protocol::MAX_SECRET_BYTES);
    }
    if config.buffer_bytes.is_some() && !matches!(config.mode, Mode::Servtd) {
        bail!("--buffer-bytes is only supported with --mode servtd");
    }
    if config.buffer_bytes.is_some() && config.arrival_rate.is_none() {
        bail!("--arrival-rate is required when --buffer-bytes is set");
    }
    if let Some(rate) = config.arrival_rate {
        if rate <= 0.0 {
            bail!("--arrival-rate must be greater than 0");
        }
    }
    if config.duration_sec == 0 {
        bail!("--duration-sec must be greater than 0");
    }
    Ok(())
}
