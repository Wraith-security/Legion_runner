//! `legionr-fim`: the Legion Runner file-integrity agent.
//!
//! A tiny, dependency-light binary the Harden Runner action drives at runtime
//! (the same release-asset pattern as the `legionr-bpf` eBPF agent). The real
//! logic lives in [`legionr_core::fim`]; this is just the CLI surface.
//!
//! Usage:
//!   legionr-fim snapshot <out.json> [--workspace DIR] [--extra PATH]...
//!       Snapshot the tamper targets. Writes the baseline to <out.json> and
//!       prints `{"sensitive":N,"source":M}` to stdout.
//!
//!   legionr-fim diff <snapshot.json>
//!       Re-fingerprint the tracked paths and print a JSON array of changes
//!       ([{ "path", "reason", "scope" }, ...]) to stdout.

use std::path::PathBuf;
use std::process::ExitCode;

use legionr_core::fim;

const USAGE: &str = "legionr-fim: Legion Runner file-integrity agent\n\n\
     usage:\n  \
     legionr-fim snapshot <out.json> [--workspace DIR] [--extra PATH]...\n  \
     legionr-fim diff <snapshot.json>";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("snapshot") => cmd_snapshot(&args[1..]),
        Some("diff") => cmd_diff(&args[1..]),
        Some("--version") | Some("-V") => {
            println!("legionr-fim {}", legionr_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | Some("help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// What `snapshot` was asked to do.
#[derive(Debug, PartialEq)]
enum SnapshotArgs {
    Help,
    Run {
        out: PathBuf,
        workspace: Option<PathBuf>,
        extra: Vec<PathBuf>,
    },
}

/// Parse `snapshot`'s arguments. Anything starting with `-` that is not a
/// known option is an error, never the output path: `snapshot --help` used to
/// write a snapshot to a file named `--help`.
fn parse_snapshot_args(args: &[String]) -> Result<SnapshotArgs, String> {
    let mut out: Option<PathBuf> = None;
    let mut workspace: Option<PathBuf> = None;
    let mut extra: Vec<PathBuf> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok(SnapshotArgs::Help),
            opt @ ("--workspace" | "--extra") => {
                i += 1;
                let v = args.get(i).ok_or_else(|| format!("{opt} needs a value"))?;
                if opt == "--workspace" {
                    workspace = Some(PathBuf::from(v));
                } else {
                    extra.push(PathBuf::from(v));
                }
            }
            v if v.starts_with('-') => return Err(format!("unknown option {v}")),
            v if out.is_none() => out = Some(PathBuf::from(v)),
            v => return Err(format!("unexpected argument {v}")),
        }
        i += 1;
    }
    let out = out.ok_or_else(|| "missing <out.json>".to_string())?;
    Ok(SnapshotArgs::Run {
        out,
        workspace,
        extra,
    })
}

fn cmd_snapshot(args: &[String]) -> ExitCode {
    let (out, workspace, extra) = match parse_snapshot_args(args) {
        Ok(SnapshotArgs::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(SnapshotArgs::Run {
            out,
            workspace,
            extra,
        }) => (out, workspace, extra),
        Err(e) => {
            eprintln!("legionr-fim snapshot: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let workspace =
        workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/root"));

    let snap = fim::snapshot(&workspace, &home, &extra);
    let summary = serde_json::json!({
        "sensitive": snap.sensitive.len(),
        "source": snap.source.len(),
    });

    let bytes = match serde_json::to_vec(&snap) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("legionr-fim snapshot: serialize: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = std::fs::write(&out, bytes) {
        eprintln!("legionr-fim snapshot: write {}: {e}", out.display());
        return ExitCode::FAILURE;
    }
    println!("{summary}");
    ExitCode::SUCCESS
}

fn cmd_diff(args: &[String]) -> ExitCode {
    let snap_path = match args.first() {
        Some(p) => PathBuf::from(p),
        None => {
            eprintln!("legionr-fim diff: missing <snapshot.json>");
            return ExitCode::from(2);
        }
    };

    let snap: fim::Snapshot = match std::fs::read(&snap_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(s) => s,
        None => {
            // No usable baseline: emit an empty change set, not an error, so the
            // action's post step degrades gracefully.
            println!("[]");
            return ExitCode::SUCCESS;
        }
    };

    let changes = fim::diff(&snap);
    match serde_json::to_string(&changes) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("legionr-fim diff: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn help_is_never_an_output_path() {
        assert_eq!(
            parse_snapshot_args(&args(&["--help"])),
            Ok(SnapshotArgs::Help)
        );
        assert_eq!(parse_snapshot_args(&args(&["-h"])), Ok(SnapshotArgs::Help));
        assert_eq!(
            parse_snapshot_args(&args(&["out.json", "--help"])),
            Ok(SnapshotArgs::Help)
        );
    }

    #[test]
    fn unknown_options_are_errors() {
        assert!(parse_snapshot_args(&args(&["--frobnicate"])).is_err());
        assert!(parse_snapshot_args(&args(&["-x", "out.json"])).is_err());
    }

    #[test]
    fn a_missing_value_or_output_is_an_error() {
        assert!(parse_snapshot_args(&args(&["out.json", "--workspace"])).is_err());
        assert!(parse_snapshot_args(&args(&["--extra", "a"])).is_err());
        assert!(parse_snapshot_args(&args(&["a.json", "b.json"])).is_err());
    }

    #[test]
    fn options_are_parsed_in_any_order() {
        let got = parse_snapshot_args(&args(&[
            "--extra",
            "/x",
            "snap.json",
            "--workspace",
            "/ws",
            "--extra",
            "/y",
        ]))
        .unwrap();
        assert_eq!(
            got,
            SnapshotArgs::Run {
                out: PathBuf::from("snap.json"),
                workspace: Some(PathBuf::from("/ws")),
                extra: vec![PathBuf::from("/x"), PathBuf::from("/y")],
            }
        );
    }
}
