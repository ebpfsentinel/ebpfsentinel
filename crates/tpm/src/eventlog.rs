//! The firmware's TCG PC Client event log, crypto-agile format, as the kernel
//! exposes it at `/sys/kernel/security/tpm0/binary_bios_measurements`.
//!
//! The log is little-endian. Its first event is a SHA-1 format header whose
//! data is the `Spec ID Event03` structure naming the digest sizes; every
//! event after it is a `TCG_PCR_EVENT2` carrying one digest per bank.
//! `EV_NO_ACTION` events are informational and never extended; the
//! `StartupLocality` one among them sets PCR 0's reset value.

use crate::alg;
use crate::marshal::{Error, Reader, Result};

/// `EV_NO_ACTION`.
pub const EV_NO_ACTION: u32 = 0x0000_0003;

const SPEC_ID_SIGNATURE: &[u8; 16] = b"Spec ID Event03\0";
const STARTUP_LOCALITY_SIGNATURE: &[u8; 16] = b"StartupLocality\0";

/// Largest event data a firmware log entry is read with: far past any real
/// event, short of an allocation a corrupt size would force.
const EVENT_DATA_MAX: usize = 16 << 20;

/// One measured event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The PCR it was extended into.
    pub pcr: u32,
    /// The event type (`EV_SEPARATOR`, `EV_EFI_BOOT_SERVICES_APPLICATION`...).
    pub event_type: u32,
    /// One digest per bank: algorithm and bytes.
    pub digests: Vec<(u16, Vec<u8>)>,
    /// The event data.
    pub data: Vec<u8>,
}

impl Event {
    /// The SHA-256 bank digest, when the event carries one.
    #[must_use]
    pub fn sha256(&self) -> Option<[u8; 32]> {
        self.digests
            .iter()
            .find(|(a, _)| *a == alg::SHA256)
            .and_then(|(_, d)| d.as_slice().try_into().ok())
    }

    /// Whether the event is extended into its PCR: every event except
    /// `EV_NO_ACTION`.
    #[must_use]
    pub fn is_extended(&self) -> bool {
        self.event_type != EV_NO_ACTION
    }
}

/// A parsed event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLog {
    /// The banks the header declares: algorithm and digest size.
    pub algorithms: Vec<(u16, u16)>,
    /// Every event after the header, `EV_NO_ACTION` ones included.
    pub events: Vec<Event>,
    /// The locality the TPM was started from, when the log says.
    pub startup_locality: Option<u8>,
}

impl EventLog {
    /// Parse a crypto-agile log. A SHA-1 only log (no `Spec ID Event03`
    /// header) is refused.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let algorithms = read_header(&mut r)?;
        let mut events = Vec::new();
        let mut startup_locality = None;
        while r.remaining() > 0 {
            let event = read_event(&mut r, &algorithms)?;
            if event.event_type == EV_NO_ACTION
                && event.data.len() == 17
                && event.data.starts_with(STARTUP_LOCALITY_SIGNATURE)
            {
                startup_locality = Some(event.data[16]);
            }
            events.push(event);
        }
        Ok(Self {
            algorithms,
            events,
            startup_locality,
        })
    }

    /// The SHA-256 digests extended into `pcr`, in log order.
    ///
    /// # Errors
    ///
    /// An extended event into `pcr` has no SHA-256 digest.
    pub fn sha256_digests(&self, pcr: u32) -> Result<Vec<[u8; 32]>> {
        self.events
            .iter()
            .filter(|e| e.pcr == pcr && e.is_extended())
            .map(|e| {
                e.sha256().ok_or_else(|| {
                    Error::malformed(format!("an event into PCR {pcr} has no SHA-256 digest"))
                })
            })
            .collect()
    }

    /// The SHA-256 value the log says `pcr` holds.
    ///
    /// # Errors
    ///
    /// An extended event into `pcr` has no SHA-256 digest.
    pub fn replay(&self, pcr: u32) -> Result<[u8; 32]> {
        Ok(crate::replay::replay_from(
            crate::replay::initial_value(pcr, self.startup_locality),
            self.sha256_digests(pcr)?,
        ))
    }
}

fn read_header(r: &mut Reader<'_>) -> Result<Vec<(u16, u16)>> {
    let _pcr = r.u32_le()?;
    let event_type = r.u32_le()?;
    let _sha1 = r.take(20)?;
    let size = r.u32_le()? as usize;
    if event_type != EV_NO_ACTION || size < SPEC_ID_SIGNATURE.len() + 12 {
        return Err(Error::malformed(
            "the first event is not a Spec ID Event03 header: not a crypto-agile log",
        ));
    }
    let data = r.take(size)?;
    let mut h = Reader::new(data);
    if h.take(16)? != SPEC_ID_SIGNATURE {
        return Err(Error::malformed(
            "the first event is not a Spec ID Event03 header: not a crypto-agile log",
        ));
    }
    let _platform_class = h.u32_le()?;
    let _version = h.take(3)?;
    let _uintn_size = h.u8()?;
    let count = h.u32_le()?;
    if count == 0 || count > 16 {
        return Err(Error::malformed(format!(
            "{count} digest algorithms declared"
        )));
    }
    let mut algorithms = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let id = h.u16_le()?;
        let size = h.u16_le()?;
        algorithms.push((id, size));
    }
    let vendor = h.u8()?;
    h.take(usize::from(vendor))?;
    Ok(algorithms)
}

fn read_event(r: &mut Reader<'_>, algorithms: &[(u16, u16)]) -> Result<Event> {
    let pcr = r.u32_le()?;
    let event_type = r.u32_le()?;
    let count = r.u32_le()?;
    if count as usize > algorithms.len() {
        return Err(Error::malformed(format!(
            "an event carries {count} digests for {} declared banks",
            algorithms.len()
        )));
    }
    let mut digests = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let id = r.u16_le()?;
        let size = algorithms
            .iter()
            .find(|(a, _)| *a == id)
            .map(|(_, s)| usize::from(*s))
            .ok_or_else(|| {
                Error::malformed(format!("digest of undeclared algorithm 0x{id:04x}"))
            })?;
        digests.push((id, r.take(size)?.to_vec()));
    }
    let size = r.u32_le()? as usize;
    if size > EVENT_DATA_MAX {
        return Err(Error::malformed(format!("event data of {size} bytes")));
    }
    let data = r.take(size)?.to_vec();
    Ok(Event {
        pcr,
        event_type,
        digests,
        data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EV_SEPARATOR: u32 = 4;
    const EV_POST_CODE: u32 = 1;

    fn header(algorithms: &[(u16, u16)]) -> Vec<u8> {
        let mut spec = SPEC_ID_SIGNATURE.to_vec();
        spec.extend_from_slice(&0u32.to_le_bytes()); // platform class
        spec.extend_from_slice(&[0, 2, 0, 2]); // minor, major, errata, uintn size
        spec.extend_from_slice(&(algorithms.len() as u32).to_le_bytes());
        for (id, size) in algorithms {
            spec.extend_from_slice(&id.to_le_bytes());
            spec.extend_from_slice(&size.to_le_bytes());
        }
        spec.push(0); // vendor info size
        let mut out = Vec::new();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&EV_NO_ACTION.to_le_bytes());
        out.extend_from_slice(&[0; 20]);
        out.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        out.extend_from_slice(&spec);
        out
    }

    fn event(pcr: u32, kind: u32, digests: &[(u16, Vec<u8>)], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&pcr.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(digests.len() as u32).to_le_bytes());
        for (id, d) in digests {
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(d);
        }
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn both(sha256: [u8; 32]) -> Vec<(u16, Vec<u8>)> {
        vec![(alg::SHA1, vec![0xee; 20]), (alg::SHA256, sha256.to_vec())]
    }

    fn log() -> Vec<u8> {
        let mut bytes = header(&[(alg::SHA1, 20), (alg::SHA256, 32)]);
        let mut locality = STARTUP_LOCALITY_SIGNATURE.to_vec();
        locality.push(3);
        bytes.extend(event(0, EV_NO_ACTION, &both([0; 32]), &locality));
        bytes.extend(event(0, EV_POST_CODE, &both([0xa0; 32]), b"POST CODE"));
        bytes.extend(event(7, EV_SEPARATOR, &both([0x07; 32]), &[0; 4]));
        bytes.extend(event(0, EV_SEPARATOR, &both([0xa1; 32]), &[0; 4]));
        bytes
    }

    #[test]
    fn a_crypto_agile_log_gives_its_banks_events_and_startup_locality() {
        let parsed = EventLog::parse(&log()).unwrap();
        assert_eq!(parsed.algorithms, vec![(alg::SHA1, 20), (alg::SHA256, 32)]);
        assert_eq!(parsed.events.len(), 4);
        assert_eq!(parsed.startup_locality, Some(3));
        assert_eq!(parsed.events[1].data, b"POST CODE");
    }

    #[test]
    fn a_replay_skips_no_action_events_and_starts_pcr_zero_from_its_locality() {
        let parsed = EventLog::parse(&log()).unwrap();
        assert_eq!(
            parsed.sha256_digests(0).unwrap(),
            vec![[0xa0; 32], [0xa1; 32]]
        );
        let mut start = [0u8; 32];
        start[31] = 3;
        let expected = crate::replay::replay_from(start, [[0xa0; 32], [0xa1; 32]]);
        assert_eq!(parsed.replay(0).unwrap(), expected);
        assert_eq!(
            parsed.replay(7).unwrap(),
            crate::replay::extend(&[0; 32], &[0x07; 32])
        );
        assert_eq!(parsed.replay(4).unwrap(), [0; 32]);
    }

    #[test]
    fn a_sha1_only_log_or_a_cut_event_is_refused() {
        let mut sha1_only = Vec::new();
        sha1_only.extend_from_slice(&0u32.to_le_bytes());
        sha1_only.extend_from_slice(&8u32.to_le_bytes()); // EV_S_CRTM_VERSION
        sha1_only.extend_from_slice(&[0; 20]);
        sha1_only.extend_from_slice(&0u32.to_le_bytes());
        assert!(
            EventLog::parse(&sha1_only)
                .unwrap_err()
                .to_string()
                .contains("crypto-agile")
        );
        let bytes = log();
        assert!(EventLog::parse(&bytes[..bytes.len() - 2]).is_err());
    }

    #[test]
    fn a_digest_of_an_undeclared_bank_is_refused() {
        let mut bytes = header(&[(alg::SHA256, 32)]);
        bytes.extend(event(0, EV_SEPARATOR, &[(alg::SHA384, vec![0; 48])], &[]));
        assert!(EventLog::parse(&bytes).is_err());
    }
}
