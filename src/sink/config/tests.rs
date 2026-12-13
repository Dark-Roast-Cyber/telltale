use std::path::PathBuf;

use tempfile::tempdir;
#[cfg(unix)]
use tempfile::tempdir_in;

#[cfg(unix)]
use super::JsonlSpec;
use super::{
    CliSinkOverrides, ConfigDeliveryPolicy, DeliveryConfig, SecretValue, SinkKind, SinkSpec,
    build_sink_set, load_outputs_config_with_delivery,
};
use crate::sink::outbox::{CapacityLimits, DEFAULT_MAX_PENDING_BYTES, DEFAULT_MAX_PENDING_EVENTS};
use crate::sink::{RotationConfig, SinkSet};

fn load_outputs_config(paths: &[PathBuf]) -> Result<Vec<SinkSpec>, Box<dyn std::error::Error>> {
    Ok(load_outputs_config_with_delivery(paths)?.sinks)
}

/// Build `specs` as an outputs config with best-effort delivery; no specs
/// selects the legacy default sinks.
fn build_best_effort(
    specs: &[SinkSpec],
    cli: &CliSinkOverrides<'_>,
) -> Result<SinkSet, Box<dyn std::error::Error>> {
    build_sink_set(
        specs,
        !specs.is_empty(),
        cli,
        &DeliveryConfig::default(),
        true,
    )
}

fn write_outputs(dir: &std::path::Path, file_name: &str, contents: &str) -> PathBuf {
    let path = dir.join(file_name);
    std::fs::write(&path, contents).expect("write outputs yaml");
    path
}

fn cli_defaults<'a>(log_path: &'a std::path::Path) -> CliSinkOverrides<'a> {
    CliSinkOverrides {
        log_path,
        rotation: RotationConfig::default(),
        splunk_hec_endpoint: None,
        splunk_hec_token: None,
    }
}

#[cfg(unix)]
fn pure_durable_sink_set(
    log_path: &std::path::Path,
    outbox_path: &std::path::Path,
) -> Result<SinkSet, Box<dyn std::error::Error>> {
    let specs = [SinkSpec {
        name: "canonical".to_string(),
        enabled: true,
        kind: SinkKind::Jsonl(JsonlSpec {
            path: Some(log_path.to_path_buf()),
            rotation: None,
        }),
        origin_path: None,
    }];
    let delivery = DeliveryConfig {
        policy: ConfigDeliveryPolicy::Durable,
        outbox_path: Some(outbox_path.to_path_buf()),
        capacity_limits: CapacityLimits::default(),
    };
    build_sink_set(&specs, true, &cli_defaults(log_path), &delivery, false)
}

mod building;
mod durable_mode;
mod parsing;
#[cfg(unix)]
mod path_aliases;
