//! CLI entrypoint for `aegis-ledger`.

use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};

use aegis_ledger::ledger::{replay_bundle, verify_ledger};
use aegis_ledger::run_triage_pipeline;
use aegis_ledger::skills::load_skills_dir;
use aegis_ledger::triage::TriageConfig;
use aegis_ledger::types::{LedgerStatus, TriageMode, WindowSeconds};

#[derive(Parser, Debug)]
#[command(
    name = "aegis-ledger",
    version,
    about = "Local-first SOC L2 Alert Fusion, Skill-Pack Runbooks, & Replayable Cryptographic Decision Ledger"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Ingest alerts, correlate incidents, match SOC runbooks, triage, and write a cryptographic ledger.
    Triage {
        /// Input alerts file (.jsonl or .json).
        #[arg(short, long)]
        input: PathBuf,

        /// Execution mode (`offline`, `ollama`, `gemini`, `openai-compat`).
        #[arg(short, long, value_enum, default_value_t = TriageMode::Offline)]
        mode: TriageMode,

        /// Sliding correlation window in seconds (must be > 0).
        #[arg(short, long, default_value_t = 900)]
        window: u64,

        /// Directory containing Markdown+YAML SOC L2 skill runbooks.
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,

        /// Output directory for `ledger.jsonl`, `report.md`, and `bundle.json`.
        #[arg(short, long, default_value = "out")]
        out_dir: PathBuf,

        /// Optional path to a `.env` file for provider configuration.
        #[arg(long)]
        env_file: Option<PathBuf>,

        /// Optional model override for the selected AI provider.
        #[arg(long)]
        model: Option<String>,

        /// Optional base URL override for the selected AI provider.
        #[arg(long)]
        base_url: Option<String>,

        /// HTTP request timeout in seconds for AI providers.
        #[arg(long, default_value_t = 20)]
        timeout_secs: u64,

        /// Print machine-readable JSON summary to stdout.
        #[arg(long)]
        json: bool,
    },

    /// Independently verify SHA-256 hash-chain integrity of a `ledger.jsonl` file.
    Verify {
        /// Path to `ledger.jsonl`.
        #[arg(short, long)]
        ledger: PathBuf,

        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// Verify ledger integrity and deterministically replay a saved decision bundle.
    Replay {
        /// Path to `ledger.jsonl`.
        #[arg(short, long)]
        ledger: PathBuf,

        /// Path to `bundle.json`.
        #[arg(short, long)]
        bundle: PathBuf,

        /// Directory containing Markdown+YAML SOC L2 skill runbooks.
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,

        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },

    /// List and inspect loaded SOC L2 Markdown skill runbooks.
    Skills {
        /// Directory containing Markdown+YAML SOC L2 skill runbooks.
        #[arg(long, default_value = "skills")]
        skills_dir: PathBuf,

        /// Filter runbooks by tactic substring (case-insensitive).
        #[arg(long)]
        tactic: Option<String>,

        /// Filter runbooks by tag (case-insensitive).
        #[arg(long)]
        tag: Option<String>,

        /// Output format (`table` or `json`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
}

struct TriageArgs {
    input: PathBuf,
    mode: TriageMode,
    window: u64,
    skills_dir: PathBuf,
    out_dir: PathBuf,
    env_file: Option<PathBuf>,
    model: Option<String>,
    base_url: Option<String>,
    timeout_secs: u64,
    json: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let mut stderr = io::stderr().lock();
            if writeln!(stderr, "error: {err}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::FAILURE
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let cli = Cli::parse();
    let mut stdout = io::stdout().lock();

    match cli.command {
        Command::Triage {
            input,
            mode,
            window,
            skills_dir,
            out_dir,
            env_file,
            model,
            base_url,
            timeout_secs,
            json,
        } => run_triage(
            &TriageArgs {
                input,
                mode,
                window,
                skills_dir,
                out_dir,
                env_file,
                model,
                base_url,
                timeout_secs,
                json,
            },
            &mut stdout,
        ),
        Command::Verify { ledger, json } => run_verify(&ledger, json, &mut stdout),
        Command::Replay {
            ledger,
            bundle,
            skills_dir,
            json,
        } => run_replay(&ledger, &bundle, &skills_dir, json, &mut stdout),
        Command::Skills {
            skills_dir,
            tactic,
            tag,
            format,
        } => run_skills(
            &skills_dir,
            tactic.as_deref(),
            tag.as_deref(),
            format,
            &mut stdout,
        ),
    }
}

fn run_triage(args: &TriageArgs, stdout: &mut impl io::Write) -> anyhow::Result<ExitCode> {
    let window_secs = WindowSeconds::try_new(args.window)?;
    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    let config = TriageConfig::load(
        args.mode,
        timeout,
        args.env_file.as_deref(),
        args.model.as_deref(),
        args.base_url.as_deref(),
    )?;

    let artifacts = run_triage_pipeline(
        &args.input,
        &args.skills_dir,
        &args.out_dir,
        window_secs,
        &config,
    )?;

    if args.json {
        let summary = serde_json::json!({
            "alerts_ingested": artifacts.bundle.alerts.len(),
            "incidents_correlated": artifacts.bundle.incidents.len(),
            "ledger_entries": artifacts.bundle.ledger_entry_count,
            "ledger_head_hash": artifacts.bundle.ledger_head_hash,
            "ledger_path": artifacts.ledger_path,
            "report_path": artifacts.report_path,
            "bundle_path": artifacts.bundle_path,
        });
        writeln!(stdout, "{}", serde_json::to_string_pretty(&summary)?)?;
    } else {
        writeln!(
            stdout,
            "aegis-ledger triage complete: {} alert(s) -> {} incident(s)",
            artifacts.bundle.alerts.len(),
            artifacts.bundle.incidents.len()
        )?;
        for inc in &artifacts.bundle.incidents {
            if let Some(dec) = artifacts.bundle.decisions.get(&inc.id) {
                writeln!(
                    stdout,
                    "  - {} | {} | risk={}/100 | verdict={} ({}%) | provider={}",
                    inc.id,
                    inc.severity,
                    inc.risk_score,
                    dec.verdict,
                    dec.confidence,
                    dec.provenance.provider_name
                )?;
            }
        }
        writeln!(
            stdout,
            "ledger: {} ({} entries, head={})",
            artifacts.ledger_path.display(),
            artifacts.bundle.ledger_entry_count,
            artifacts.bundle.ledger_head_hash
        )?;
        writeln!(stdout, "report: {}", artifacts.report_path.display())?;
        writeln!(stdout, "bundle: {}", artifacts.bundle_path.display())?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_verify(ledger: &Path, json: bool, stdout: &mut impl io::Write) -> anyhow::Result<ExitCode> {
    let status = verify_ledger(ledger)?;
    if json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&status)?)?;
    }
    match status {
        LedgerStatus::Valid { entries, head_hash } => {
            if !json {
                writeln!(
                    stdout,
                    "VALID: verified {entries} entries (head={head_hash})"
                )?;
            }
            Ok(ExitCode::SUCCESS)
        }
        LedgerStatus::Tampered { seq, reason } => {
            if !json {
                writeln!(stdout, "TAMPERED at seq {seq}: {reason}")?;
            }
            Ok(ExitCode::from(2))
        }
    }
}

fn run_replay(
    ledger: &Path,
    bundle: &Path,
    skills_dir: &Path,
    json: bool,
    stdout: &mut impl io::Write,
) -> anyhow::Result<ExitCode> {
    let report = replay_bundle(ledger, bundle, skills_dir)?;
    if json {
        writeln!(stdout, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        writeln!(
            stdout,
            "REPLAY VERIFIED: {} deterministic step(s) checked, {} incident(s) reproduced (mode={})",
            report.deterministic_steps_checked, report.incidents_reproduced, report.recorded_mode
        )?;
        for note in &report.notes {
            writeln!(stdout, "  note: {note}")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_skills(
    skills_dir: &Path,
    tactic: Option<&str>,
    tag: Option<&str>,
    format: OutputFormat,
    stdout: &mut impl io::Write,
) -> anyhow::Result<ExitCode> {
    let mut runbooks = load_skills_dir(skills_dir)?;
    if let Some(tactic_filter) = tactic {
        let needle = tactic_filter.to_ascii_lowercase();
        runbooks.retain(|rb| {
            rb.tactics
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle))
        });
    }
    if let Some(tag_filter) = tag {
        let needle = tag_filter.to_ascii_lowercase();
        runbooks.retain(|rb| rb.tags.iter().any(|t| t == &needle));
    }

    match format {
        OutputFormat::Json => {
            writeln!(stdout, "{}", serde_json::to_string_pretty(&runbooks)?)?;
        }
        OutputFormat::Table => {
            writeln!(stdout, "Loaded {} SOC L2 skill runbook(s):", runbooks.len())?;
            for rb in &runbooks {
                writeln!(
                    stdout,
                    "  - {} ({}) | floor={} | tactics=[{}] | techniques=[{}] | file={}",
                    rb.id,
                    rb.name,
                    rb.severity_floor,
                    rb.tactics.join(", "),
                    rb.techniques.join(", "),
                    rb.source_file
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
