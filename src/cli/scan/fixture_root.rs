//! A scan root that looks like Telltale's own test data: what is said of it, and
//! by which commands.

use std::path::Path;

use telltale_schema::clients::ClientId;
use telltale_sources::discovery::{
    DiscoveryRoot, FixtureSign, fixture_sign, fixture_sign_for_clients,
};

/// Attention reason of a home that scans refuse to read.
const REFUSED: &str = "scan_root_taken_for_fixtures";

/// The profile is never read as fixtures, whatever it or the current directory
/// holds.
fn sign(root: &DiscoveryRoot, clients: &[ClientId]) -> Option<FixtureSign> {
    match root {
        DiscoveryRoot::Directory(path) => fixture_sign_for_clients(path, clients),
        _ => None,
    }
}

/// Why nothing found below `root` may be written to a log, if it is a tree of
/// test data.
pub(super) fn refusal(root: &DiscoveryRoot, clients: &[ClientId]) -> Option<String> {
    let sign = sign(root, clients).filter(|sign| !sign.beside_real_store)?;
    // The binary cuts an error at about 200 characters.
    Some(format!(
        "refusing to write fixture/demo data: the root holds {} and no harness store. {}",
        sign.path.display(),
        next_step(&sign)
    ))
}

/// Whether `root` holds what looks like test data beside real session stores, and
/// it is not read.
pub(super) fn is_passed_over(root: &DiscoveryRoot, clients: &[ClientId]) -> bool {
    sign(root, clients).is_some_and(|sign| sign.beside_real_store)
}

/// Says that a marker has no effect: whoever put it there may expect one.
pub(crate) fn warn_of_ignored_marker(root: &DiscoveryRoot, clients: &[ClientId]) {
    if let Some(sign) = sign(root, clients)
        && sign.beside_real_store
        && sign.is_marker()
    {
        eprintln!(
            "warning: telltale: {} in the scan root is ignored, because a session store of a harness is there too; what is found is not taken for test data",
            sign.path.display()
        );
    }
}

fn next_step(sign: &FixtureSign) -> &'static str {
    if sign.is_marker() {
        "If yours, remove it; for test data use --root DIR with --dry-run or --allow-fixtures"
    } else {
        "If yours, rename it; for test data use --root DIR with --dry-run or --allow-fixtures"
    }
}

/// What `status` says of the user's home, which a scheduled scan names with
/// `--root`.
pub(super) struct HomeStatus {
    sign: FixtureSign,
}

impl HomeStatus {
    pub(super) fn of(home: Option<&Path>) -> Option<Self> {
        Some(Self {
            sign: fixture_sign(home?)?,
        })
    }

    pub(super) fn attention_reason(&self) -> Option<&'static str> {
        (!self.sign.beside_real_store).then_some(REFUSED)
    }

    pub(super) fn json(&self) -> serde_json::Value {
        let refused = !self.sign.beside_real_store;
        serde_json::json!({
            "found_in_home": self.sign.path.display().to_string(),
            "effect": if refused { "scans_with_this_root_refused" } else { "not_read" },
            "next_step": refused.then(|| next_step(&self.sign)),
        })
    }

    /// For a status that has nothing else to show.
    pub(super) fn explain(&self, error: &str) -> String {
        if self.sign.beside_real_store {
            return error.to_owned();
        }
        format!(
            "{error}: your home holds {} and no harness store, so a scan of it is refused. {}",
            self.sign.path.display(),
            next_step(&self.sign)
        )
    }
}
