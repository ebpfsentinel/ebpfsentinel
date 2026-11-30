use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use domain::common::error::DomainError;
use ebpfsentinel_warden_client::ReconnectingClient;

/// The longest reply wait the warden grants one probe.
const WARDEN_MAX_PROBE: Duration = Duration::from_secs(10);

/// Sends the Multi-WAN gateway ICMP probe through the warden. The rootless
/// agent holds neither a raw socket nor a ping socket over the host network
/// namespace, so `ping` run from it fails before it sends anything; the warden
/// sends the echo out of the gateway's interface instead, to the targets its
/// policy names.
pub struct WardenIcmpProbe {
    client: Mutex<ReconnectingClient>,
}

impl WardenIcmpProbe {
    /// Build an adapter talking to the warden at `sock`. The call waits for
    /// the reply, so its bound is the longest probe plus room for the answer.
    #[must_use]
    pub fn new(sock: PathBuf) -> Self {
        Self {
            client: Mutex::new(ReconnectingClient::with_timeout(
                sock,
                WARDEN_MAX_PROBE + Duration::from_secs(2),
            )),
        }
    }

    /// Probe `target` out of `interface` (unbound when empty), waiting at
    /// most `timeout` for the reply.
    ///
    /// # Errors
    ///
    /// No reply came back in time, the warden refused the probe, or the
    /// warden could not be reached.
    pub fn probe(
        &self,
        interface: &str,
        target: &str,
        timeout: Duration,
    ) -> Result<(), DomainError> {
        let timeout_ms =
            u32::try_from(timeout.min(WARDEN_MAX_PROBE).as_millis()).unwrap_or(u32::MAX);
        let mut client = self
            .client
            .lock()
            .map_err(|_| DomainError::EngineError("warden client lock poisoned".into()))?;
        client
            .icmp_probe(interface, target, timeout_ms)
            .map_err(|e| DomainError::EngineError(format!("warden icmp_probe failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::WardenIcmpProbe;
    use std::time::Duration;

    #[test]
    fn an_unreachable_warden_reads_as_a_failed_probe() {
        let probe = WardenIcmpProbe::new("/nonexistent/warden.sock".into());
        assert!(
            probe
                .probe("eth0", "192.0.2.1", Duration::from_secs(1))
                .is_err()
        );
    }
}
