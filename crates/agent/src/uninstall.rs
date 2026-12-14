//! Taking the agent's hooks off the node.
//!
//! The agent's XDP, TC and cgroup links are pinned on the host bpffs so the
//! datapath keeps enforcing after the process stops, crashes or is killed.
//! Removing those pins is the one way to take them off, and this is the
//! command that does it: through the warden where one holds them, directly
//! otherwise. The map pins go with them.
//!
//! A running agent still holds its own descriptors to the links, so they stay
//! attached until it stops; once it has, nothing is left in the kernel.

use std::path::PathBuf;

use adapters::ebpf::{DEFAULT_BPF_PIN_PATH, EbpfLoader};
use anyhow::{Context, Result};
use ebpfsentinel_warden::{held_programs, link_pins};
use ebpfsentinel_warden_client::WardenClient;

use crate::startup::DLP_PIN_PATH;

/// Where DLP pinned its maps before they moved under
/// [`DEFAULT_BPF_PIN_PATH`]. Nothing pins there any more; a host upgraded from
/// then may still carry it.
pub const LEGACY_DLP_PIN_PATH: &str = "/sys/fs/bpf/ebpfsentinel-dlp";

/// Every bpffs directory the agent and its warden pin in on a node, at their
/// default paths. `uninstall` removes them all; the package scripts sweep the
/// same list after it, for a host where the binary is already gone, and a test
/// below holds their `PIN_DIRS=` line to this one.
pub const PIN_DIRS: [&str; 4] = [
    link_pins::DEFAULT_LINK_PIN_DIR,
    held_programs::DEFAULT_HELD_PROGRAM_DIR,
    DEFAULT_BPF_PIN_PATH,
    LEGACY_DLP_PIN_PATH,
];

/// What `uninstall` removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uninstalled {
    /// How the link pins were removed.
    pub through: Route,
    /// The link pins removed, where the route can count them.
    pub links: Option<usize>,
}

/// Who removed the link pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// The warden at this socket, which holds them for a rootless agent.
    Warden(PathBuf),
    /// This process, in this directory.
    Direct(PathBuf),
}

/// Remove every link pin and map pin the agent left on this node.
///
/// `warden_sock` names the warden holding the pins; without one they are
/// removed from the host bpffs directly, which needs the privileges to unlink
/// there, and the programs the warden held are unpinned with them: a removal
/// leaves nothing of ours in the node's bpffs.
pub fn run(warden_sock: Option<PathBuf>) -> Result<Uninstalled> {
    let outcome = if let Some(sock) = warden_sock {
        let mut client = WardenClient::connect(&sock)
            .with_context(|| format!("connecting to the warden at {}", sock.display()))?;
        client
            .unpin_links(&[])
            .context("the warden refused to remove the link pins")?;
        Uninstalled {
            through: Route::Warden(sock),
            links: None,
        }
    } else {
        let dir = link_pins::pin_dir();
        let removed = link_pins::unpin(&dir, &[]).map_err(anyhow::Error::msg)?;
        // The directory goes too when it is empty; a pin that appeared in
        // between keeps it, which is not this command's to fight.
        let _ = std::fs::remove_dir(&dir);
        EbpfLoader::cleanup_pin_path_because(
            &held_programs::held_dir().to_string_lossy(),
            "uninstall",
        );
        Uninstalled {
            through: Route::Direct(dir),
            links: Some(removed),
        }
    };
    EbpfLoader::cleanup_pin_path_because(DEFAULT_BPF_PIN_PATH, "uninstall");
    EbpfLoader::cleanup_pin_path_because(DLP_PIN_PATH, "uninstall");
    EbpfLoader::cleanup_pin_path_because(LEGACY_DLP_PIN_PATH, "uninstall");
    Ok(outcome)
}

/// The line `uninstall` prints.
#[must_use]
pub fn report(outcome: &Uninstalled) -> String {
    let what = match (&outcome.through, outcome.links) {
        (Route::Warden(sock), _) => {
            format!("link pins removed by the warden at {}", sock.display())
        }
        (Route::Direct(dir), Some(n)) => format!("{n} link pin(s) removed from {}", dir.display()),
        (Route::Direct(dir), None) => format!("link pins removed from {}", dir.display()),
    };
    format!(
        "{what}; map pins removed. A running agent keeps its hooks until it stops, then nothing is left attached."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_names_the_route() {
        let direct = report(&Uninstalled {
            through: Route::Direct(PathBuf::from("/sys/fs/bpf/ebpfsentinel-links")),
            links: Some(3),
        });
        assert!(direct.starts_with("3 link pin(s) removed from /sys/fs/bpf/ebpfsentinel-links"));
        let brokered = report(&Uninstalled {
            through: Route::Warden(PathBuf::from("/run/ebpfsentinel/warden.sock")),
            links: None,
        });
        assert!(brokered.contains("by the warden at /run/ebpfsentinel/warden.sock"));
    }

    /// The `PIN_DIRS="..."` line of a script, split on spaces.
    fn script_pin_dirs(relative: &str) -> Vec<String> {
        let path = format!("{}/../../{relative}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path).expect("script readable");
        let line = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("PIN_DIRS=\""))
            .unwrap_or_else(|| panic!("{relative} carries no PIN_DIRS= line"));
        line.trim_end_matches('"')
            .split_whitespace()
            .map(str::to_string)
            .collect()
    }

    #[test]
    fn every_script_that_sweeps_pins_sweeps_the_same_directories() {
        for script in ["dist/packaging/postrm.sh", "dist/uninstall.sh"] {
            assert_eq!(script_pin_dirs(script), PIN_DIRS, "{script}");
        }
    }

    #[test]
    fn the_list_names_the_link_and_held_directories() {
        assert!(PIN_DIRS.contains(&"/sys/fs/bpf/ebpfsentinel-links"));
        assert!(PIN_DIRS.contains(&"/sys/fs/bpf/ebpfsentinel-held"));
    }
}
