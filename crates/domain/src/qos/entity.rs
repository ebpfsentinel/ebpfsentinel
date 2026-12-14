use serde::{Deserialize, Serialize};

use super::cgroup_shaping::{DEFAULT_HORIZON_MS, MAX_HORIZON_MS};
use super::error::QosError;

/// Direction for `QoS` shaping: ingress, egress, or both.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosDirection {
    Ingress,
    #[default]
    Egress,
    Both,
}

impl QosDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingress => "ingress",
            Self::Egress => "egress",
            Self::Both => "both",
        }
    }
}

impl std::fmt::Display for QosDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a pipe does with traffic above its rate.
///
/// `Shape` holds it back: each packet is given a departure time on the
/// queue's clock and the qdisc of the interface it leaves on releases it then,
/// so a sender sees delay and slows down instead of losing packets. That needs
/// an interface whose root qdisc honours departure times (`fq`); on any other
/// interface, and on the ingress hook where no qdisc holds a packet, a shaped
/// pipe polices. `Police` drops what exceeds the rate at once, the behaviour
/// every pipe had before shaping existed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosMode {
    #[default]
    Shape,
    Police,
}

impl QosMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shape => "shape",
            Self::Police => "police",
        }
    }
}

impl std::fmt::Display for QosMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The horizon of a pipe that names none.
pub const fn default_pipe_horizon_ms() -> u32 {
    DEFAULT_HORIZON_MS
}

/// The largest DSCP code point: six bits.
pub const MAX_DSCP: u8 = 63;

/// A `QoS` pipe - bandwidth limiter with optional delay and loss.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosPipe {
    /// Unique pipe identifier.
    pub id: String,
    /// Bandwidth limit in bits per second.
    pub rate_bps: u64,
    /// Maximum burst size in bytes.
    pub burst_bytes: u64,
    /// Added latency in milliseconds.
    pub delay_ms: u32,
    /// Packet loss percentage (0.0-100.0).
    pub loss_pct: f32,
    /// Direction: ingress, egress, or both.
    pub direction: QosDirection,
    /// Whether this pipe is enabled.
    pub enabled: bool,
    /// Interface group bitmask for multi-interface rule scoping.
    /// 0 = floating (applies to all interfaces). Bit 31 = invert.
    pub group_mask: u32,
    /// Tenant this pipe shapes for. 0 = global: the pipe applies to every
    /// tenant, which is the only behaviour a standalone agent can produce.
    /// A non-zero value makes the shaper skip traffic resolved to any other
    /// tenant.
    #[serde(default)]
    pub tenant_id: u32,
    /// Shape (hold back, the default) or police (drop) traffic above the
    /// rate.
    #[serde(default)]
    pub mode: QosMode,
    /// How far ahead a shaped packet may be scheduled, in milliseconds. A
    /// packet that would wait longer is dropped, and one waiting more than
    /// half of it carries an ECN mark. Ignored by a policing pipe.
    #[serde(default = "default_pipe_horizon_ms")]
    pub horizon_ms: u32,
}

impl QosPipe {
    /// Reject a pipe the shaper could not honour.
    ///
    /// The kernel caps the token bucket at `burst_bytes`, so a rate-limited
    /// pipe with no burst never holds a token and drops every packet. A pipe
    /// with `rate_bps == 0` is unlimited and needs no bucket.
    pub fn validate(&self) -> Result<(), QosError> {
        if !(0.0..=100.0).contains(&self.loss_pct) {
            return Err(QosError::InvalidLossPct(self.loss_pct));
        }
        if self.rate_bps > 0 && self.burst_bytes == 0 {
            return Err(QosError::InvalidBurst {
                id: self.id.clone(),
            });
        }
        if self.horizon_ms == 0 || self.horizon_ms > MAX_HORIZON_MS {
            return Err(QosError::InvalidPipe(format!(
                "pipe '{}': horizon must be 1 to {MAX_HORIZON_MS} ms, got {}",
                self.id, self.horizon_ms
            )));
        }
        Ok(())
    }
}

/// A `QoS` queue - the indirection classifiers point at to reach a pipe, and
/// the share of that pipe its traffic is owed.
///
/// Disabling a queue detaches every classifier that names it in one move,
/// without editing them. The queues of one pipe split it by weight when it is
/// saturated: each is owed `weight / sum of the enabled queues' weights` of
/// the pipe's rate, and a share a queue leaves unused goes to whoever is
/// sending, so a queue alone on its pipe has all of it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosQueue {
    /// Unique queue identifier.
    pub id: String,
    /// Pipe this queue is attached to.
    pub pipe_id: String,
    /// Whether this queue is enabled.
    pub enabled: bool,
    /// Relative share of the pipe, at least 1. Equal weights split the pipe
    /// evenly.
    #[serde(default = "default_weight")]
    pub weight: u16,
}

/// The weight of a queue that names none: an even split with its neighbours.
pub const fn default_weight() -> u16 {
    1
}

impl QosQueue {
    /// Reject a queue the shaper could not honour: a weight of zero would be
    /// owed nothing and divide by nothing.
    pub fn validate(&self) -> Result<(), QosError> {
        if self.weight == 0 {
            return Err(QosError::InvalidQueue(format!(
                "queue '{}': weight must be at least 1",
                self.id
            )));
        }
        Ok(())
    }
}

/// Match criteria for a `QoS` classifier:
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QosMatchRule {
    /// Source host address, `None` = wildcard.
    ///
    /// The classifier map is keyed by an exact address, so this is a single
    /// IPv4 host: a prefix would have nothing to match against.
    #[serde(default)]
    pub src_ip: Option<String>,
    /// Destination host address, `None` = wildcard. Single IPv4 host, as
    /// for [`QosMatchRule::src_ip`].
    #[serde(default)]
    pub dst_ip: Option<String>,
    /// Source port (None or 0 = wildcard).
    #[serde(default)]
    pub src_port: u16,
    /// Destination port (None or 0 = wildcard).
    #[serde(default)]
    pub dst_port: u16,
    /// IP protocol (0 = wildcard).
    #[serde(default)]
    pub protocol: u8,
    /// DSCP value (0 = wildcard).
    #[serde(default)]
    pub dscp: u8,
    /// 802.1Q VLAN ID: `None` = any VLAN, `Some(0)` = untagged traffic only,
    /// `Some(vid)` = that tag only.
    #[serde(default)]
    pub vlan_id: Option<u16>,
}

/// A `QoS` classifier - maps traffic to a queue based on match rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QosClassifier {
    /// Unique classifier identifier.
    pub id: String,
    /// Queue this classifier maps to.
    pub queue_id: String,
    /// Match criteria.
    pub match_rule: QosMatchRule,
    /// Priority (lower = matched first).
    pub priority: u32,
    /// Interface group bitmask for multi-interface rule scoping.
    /// 0 = floating (applies to all interfaces). Bit 31 = invert.
    pub group_mask: u32,
    /// Tenant this classifier applies to. 0 = global: it matches traffic from
    /// every tenant, which is the only behaviour a standalone agent can
    /// produce. A non-zero value makes the classifier skip traffic resolved to
    /// any other tenant.
    #[serde(default)]
    pub tenant_id: u32,
    /// DSCP code point (0-63) written into every packet this classifier
    /// matches, ECN bits kept. `None` leaves the packet's own code point.
    #[serde(default)]
    pub set_dscp: Option<u8>,
}

impl QosClassifier {
    /// Reject a classifier the shaper could not honour: a code point wider
    /// than six bits has nowhere to go in the header.
    pub fn validate(&self) -> Result<(), QosError> {
        if let Some(dscp) = self.set_dscp
            && dscp > MAX_DSCP
        {
            return Err(QosError::InvalidClassifier(format!(
                "classifier '{}': set_dscp must be 0 to {MAX_DSCP}, got {dscp}",
                self.id
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direction_as_str() {
        assert_eq!(QosDirection::Ingress.as_str(), "ingress");
        assert_eq!(QosDirection::Egress.as_str(), "egress");
        assert_eq!(QosDirection::Both.as_str(), "both");
    }

    #[test]
    fn direction_default_is_egress() {
        assert_eq!(QosDirection::default(), QosDirection::Egress);
    }

    #[test]
    fn a_queue_with_no_weight_reads_as_weight_one() {
        let queue: QosQueue =
            serde_json::from_str(r#"{"id":"q","pipe_id":"p","enabled":true}"#).unwrap();
        assert_eq!(queue.weight, 1);
        assert!(queue.validate().is_ok());
    }

    #[test]
    fn a_queue_weighted_zero_is_refused() {
        let queue = QosQueue {
            id: "q".into(),
            pipe_id: "p".into(),
            enabled: true,
            weight: 0,
        };
        assert!(queue.validate().is_err());
    }

    #[test]
    fn a_pipe_naming_no_mode_shapes_with_the_default_horizon() {
        let pipe: QosPipe = serde_json::from_str(
            r#"{"id":"p","rate_bps":10000000,"burst_bytes":125000,"delay_ms":0,
                "loss_pct":0.0,"direction":"egress","enabled":true,"group_mask":0}"#,
        )
        .unwrap();
        assert_eq!(pipe.mode, QosMode::Shape);
        assert_eq!(pipe.horizon_ms, DEFAULT_HORIZON_MS);
        assert!(pipe.validate().is_ok());
    }

    #[test]
    fn a_pipe_can_keep_policing() {
        let pipe: QosPipe = serde_json::from_str(
            r#"{"id":"p","rate_bps":10000000,"burst_bytes":125000,"delay_ms":0,
                "loss_pct":0.0,"direction":"egress","enabled":true,"group_mask":0,
                "mode":"police"}"#,
        )
        .unwrap();
        assert_eq!(pipe.mode, QosMode::Police);
        assert_eq!(pipe.mode.as_str(), "police");
    }

    #[test]
    fn a_pipe_horizon_outside_its_range_is_refused() {
        let mut pipe: QosPipe = serde_json::from_str(
            r#"{"id":"p","rate_bps":10000000,"burst_bytes":125000,"delay_ms":0,
                "loss_pct":0.0,"direction":"egress","enabled":true,"group_mask":0}"#,
        )
        .unwrap();
        pipe.horizon_ms = 0;
        assert!(pipe.validate().is_err());
        pipe.horizon_ms = MAX_HORIZON_MS + 1;
        assert!(pipe.validate().is_err());
        pipe.horizon_ms = MAX_HORIZON_MS;
        assert!(pipe.validate().is_ok());
    }

    #[test]
    fn a_classifier_code_point_wider_than_six_bits_is_refused() {
        let mut classifier = QosClassifier {
            id: "c".into(),
            queue_id: "q".into(),
            match_rule: QosMatchRule::default(),
            priority: 1,
            group_mask: 0,
            tenant_id: 0,
            set_dscp: Some(46),
        };
        assert!(classifier.validate().is_ok());
        classifier.set_dscp = Some(MAX_DSCP + 1);
        assert!(classifier.validate().is_err());
        classifier.set_dscp = None;
        assert!(classifier.validate().is_ok());
    }

    #[test]
    fn match_rule_default_is_wildcard() {
        let rule = QosMatchRule::default();
        assert!(rule.src_ip.is_none());
        assert!(rule.dst_ip.is_none());
        assert_eq!(rule.src_port, 0);
        assert_eq!(rule.dst_port, 0);
        assert_eq!(rule.protocol, 0);
        assert_eq!(rule.dscp, 0);
        assert_eq!(rule.vlan_id, None);
    }
}
