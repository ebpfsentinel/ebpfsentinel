//! `attestation`: evidence the node gives about what it runs.
//!
//! `attestation.tpm` has the warden measure each program the agent loads
//! into a PCR of the TPM, through the kernel's resource manager. The agent
//! never opens the TPM itself; this block is what the warden's policy is
//! written from. Off by default.

use serde::{Deserialize, Serialize};

use super::common::ConfigError;

/// The kernel's TPM resource manager, the device the warden speaks through.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

fn default_pcr() -> u8 {
    ebpfsentinel_tpm::DEFAULT_PCR
}

fn default_device() -> String {
    DEFAULT_TPM_DEVICE.to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AttestationConfig {
    /// Measuring program loads into the TPM.
    #[serde(default)]
    pub tpm: TpmAttestationConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TpmAttestationConfig {
    /// Have the warden measure every program load into the TPM. Off by
    /// default; a host without a usable TPM loads every program unmeasured
    /// and says so once.
    #[serde(default)]
    pub enabled: bool,

    /// The PCR the measurement log is extended into: 8, 9, 12, 13, 14 or
    /// 15, never one the firmware, the boot loader, IMA or the system
    /// extensions write.
    #[serde(default = "default_pcr")]
    pub pcr: u8,

    /// The TPM resource manager device.
    #[serde(default = "default_device")]
    pub device: String,
}

impl Default for TpmAttestationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pcr: default_pcr(),
            device: default_device(),
        }
    }
}

/// Why `pcr` is not one the warden may extend, `None` when it is.
fn refused_pcr(pcr: u8) -> Option<&'static str> {
    if ebpfsentinel_tpm::ALLOWED_PCRS.contains(&pcr) {
        return None;
    }
    Some(match pcr {
        0..=7 => "PCRs 0 to 7 hold the firmware and the boot loader",
        10 => "PCR 10 is IMA's",
        11 => "PCR 11 is written by sd-stub and systemd-pcrphase",
        16 | 23 => "PCRs 16 and 23 can be reset at locality 0",
        17..=22 => "PCRs 17 to 22 cannot be extended at locality 0",
        _ => "a TPM 2.0 has PCRs 0 to 23",
    })
}

impl AttestationConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.tpm.validate()
    }
}

impl TpmAttestationConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(why) = refused_pcr(self.pcr) {
            return Err(ConfigError::Validation {
                field: "attestation.tpm.pcr".to_string(),
                message: format!(
                    "PCR {} is refused: {why}; use one of {:?}",
                    self.pcr,
                    ebpfsentinel_tpm::ALLOWED_PCRS
                ),
            });
        }
        if !self.device.starts_with("/dev/") {
            return Err(ConfigError::Validation {
                field: "attestation.tpm.device".to_string(),
                message: format!("must be a device under /dev, got {:?}", self.device),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_off_on_pcr_13_through_the_resource_manager() {
        let cfg = TpmAttestationConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.pcr, 13);
        assert_eq!(cfg.device, "/dev/tpmrm0");
        assert!(AttestationConfig::default().validate().is_ok());
    }

    #[test]
    fn every_allowed_pcr_validates() {
        for pcr in ebpfsentinel_tpm::ALLOWED_PCRS {
            let cfg = TpmAttestationConfig {
                pcr,
                ..TpmAttestationConfig::default()
            };
            assert!(cfg.validate().is_ok(), "PCR {pcr}");
        }
    }

    #[test]
    fn every_other_pcr_is_refused_with_its_reason() {
        let reason = |pcr: u8| {
            let cfg = TpmAttestationConfig {
                pcr,
                ..TpmAttestationConfig::default()
            };
            match cfg.validate() {
                Err(ConfigError::Validation { field, message }) => {
                    assert_eq!(field, "attestation.tpm.pcr");
                    message
                }
                other => panic!("PCR {pcr} validated: {other:?}"),
            }
        };
        assert!(reason(0).contains("firmware"));
        assert!(reason(7).contains("boot loader"));
        assert!(reason(10).contains("IMA"));
        assert!(reason(11).contains("systemd-pcrphase"));
        assert!(reason(16).contains("reset at locality 0"));
        assert!(reason(23).contains("reset at locality 0"));
        assert!(reason(17).contains("cannot be extended"));
        assert!(reason(22).contains("cannot be extended"));
        assert!(reason(24).contains("0 to 23"));
        for pcr in 0..=u8::MAX {
            if !ebpfsentinel_tpm::ALLOWED_PCRS.contains(&pcr) {
                let _ = reason(pcr);
            }
        }
    }

    #[test]
    fn a_device_outside_dev_is_refused() {
        let cfg = TpmAttestationConfig {
            device: "tpmrm0".to_owned(),
            ..TpmAttestationConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let parsed: Result<AttestationConfig, _> =
            serde_norway::from_str("tpm:\n  enabled: true\n  pcrs: [13]\n");
        assert!(parsed.is_err());
    }
}
