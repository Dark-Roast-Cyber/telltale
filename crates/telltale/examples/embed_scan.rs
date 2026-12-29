//! Minimal embedding example: point Telltale at a directory of agent session
//! stores and receive action findings as values — no CLI, no JSONL, no SIEM.
//!
//! Run with: `cargo run -p telltale-core --example embed_scan -- <session-root>`

use std::path::PathBuf;

use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pipeline = Pipeline::builder().build()?;
    println!("compiled {} rules", pipeline.rule_count());

    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: embed_scan <session-root>")?;

    let mut options = DetailedEvaluationOptions::default();
    // The CLI has this on by default, the library does not.
    options.process_chain = true;
    let scans = match pipeline.scan_root_detailed(&root, &options) {
        Ok(scans) => scans,
        Err(error) => {
            match &error {
                PipelineError::Discovery(_) => eprintln!("could not discover session stores"),
                PipelineError::Clock(_) | PipelineError::Observation(_) => {
                    eprintln!("could not establish the scan observation time")
                }
                // PipelineError is non-exhaustive; retain a fallback for future categories.
                _ => {}
            }
            return Err(error.into());
        }
    };
    for scan in scans {
        if let Some(failure) = scan.failure() {
            println!("{} failed: {}", scan.source.source_id, failure.code());
            continue;
        }
        for action in &scan.action_findings {
            println!(
                "{} [{}] {} rules={:?} score={}",
                scan.source.source_id,
                action.severity().as_str(),
                action.stage().as_str(),
                action.rule_ids(),
                action.promotion_score()
            );
        }
    }
    Ok(())
}
