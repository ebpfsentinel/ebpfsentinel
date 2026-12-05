//! Folding logged digests back into PCR values, and the digest a quote signs
//! over its PCR values. SHA-256 bank only.

use crate::alg;
use crate::marshal::{Error, PcrSelection, Result};

/// The value of a PCR after `PCR_Extend` with `digest`:
/// `SHA-256(value || digest)`.
#[must_use]
pub fn extend(value: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    let mut both = [0u8; 64];
    both[..32].copy_from_slice(value);
    both[32..].copy_from_slice(digest);
    crate::sha256(&both)
}

/// The value a PCR holds at reset: zero, except PCR 0 started from a
/// locality other than 0, whose last byte is that locality (the event log's
/// `StartupLocality` event says which).
#[must_use]
pub fn initial_value(pcr: u32, startup_locality: Option<u8>) -> [u8; 32] {
    let mut value = [0u8; 32];
    if pcr == 0
        && let Some(locality) = startup_locality
    {
        value[31] = locality;
    }
    value
}

/// Replay `events` from `pcr`'s reset value at locality 0: the value it
/// holds once every digest is extended, in order. PCR 0 started from another
/// locality replays through [`replay_from`] and [`initial_value`].
pub fn replay<I>(pcr: u32, events: I) -> [u8; 32]
where
    I: IntoIterator<Item = [u8; 32]>,
{
    replay_from(initial_value(pcr, None), events)
}

/// Replay `events` from `start`.
pub fn replay_from<I>(start: [u8; 32], events: I) -> [u8; 32]
where
    I: IntoIterator<Item = [u8; 32]>,
{
    events
        .into_iter()
        .fold(start, |value, digest| extend(&value, &digest))
}

/// How many of `events`, extended in order from `start`, give `target`: the
/// shortest such prefix. `None` when no prefix does. A log read after the
/// quote holds lines the quote does not cover; the reader cuts it there.
pub fn prefix_reaching<I>(start: [u8; 32], events: I, target: &[u8; 32]) -> Option<usize>
where
    I: IntoIterator<Item = [u8; 32]>,
{
    let mut value = start;
    if &value == target {
        return Some(0);
    }
    for (i, digest) in events.into_iter().enumerate() {
        value = extend(&value, &digest);
        if &value == target {
            return Some(i + 1);
        }
    }
    None
}

/// The digest a quote signs over its PCRs: SHA-256 of the selected values
/// concatenated in selection order (bank by bank, ascending index).
///
/// # Errors
///
/// A bank other than SHA-256 is selected, or a selected PCR has no value.
pub fn pcr_digest(selection: &[PcrSelection], values: &[(u8, [u8; 32])]) -> Result<[u8; 32]> {
    let mut concatenated = Vec::new();
    for bank in selection {
        if bank.hash != alg::SHA256 {
            return Err(Error::malformed(format!(
                "bank 0x{:04x} selected: only SHA-256 values are read",
                bank.hash
            )));
        }
        for pcr in &bank.pcrs {
            let value = values
                .iter()
                .find(|(index, _)| index == pcr)
                .ok_or_else(|| {
                    Error::malformed(format!("PCR {pcr} is selected and has no value"))
                })?;
            concatenated.extend_from_slice(&value.1);
        }
    }
    Ok(crate::sha256(&concatenated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extending_is_the_digest_of_the_value_then_the_event() {
        let mut both = vec![0u8; 32];
        both.extend_from_slice(&[0xab; 32]);
        assert_eq!(extend(&[0; 32], &[0xab; 32]), crate::sha256(&both));
    }

    #[test]
    fn pcr_zero_starts_from_its_startup_locality() {
        assert_eq!(initial_value(0, None), [0; 32]);
        let mut three = [0; 32];
        three[31] = 3;
        assert_eq!(initial_value(0, Some(3)), three);
        // Only PCR 0 carries it.
        assert_eq!(initial_value(13, Some(3)), [0; 32]);
        assert_eq!(replay_from(initial_value(0, Some(3)), []), three);
        assert_eq!(replay(0, []), [0; 32]);
    }

    #[test]
    fn a_replay_folds_every_event_in_order() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let ab = extend(&extend(&[0; 32], &a), &b);
        assert_eq!(replay(13, [a, b]), ab);
        assert_ne!(replay(13, [b, a]), ab);
        assert_eq!(prefix_reaching([0; 32], [a, b, [3; 32]], &ab), Some(2));
        assert_eq!(prefix_reaching([0; 32], [a], &ab), None);
        assert_eq!(prefix_reaching([0; 32], [a], &[0; 32]), Some(0));
    }

    #[test]
    fn the_quoted_digest_concatenates_values_in_selection_order() {
        let selection = [PcrSelection::new(alg::SHA256, &[13, 0])];
        let values = [(13, [0xdd; 32]), (0, [0x00; 32]), (7, [0x77; 32])];
        let mut expected = vec![0x00; 32];
        expected.extend_from_slice(&[0xdd; 32]);
        assert_eq!(
            pcr_digest(&selection, &values).unwrap(),
            crate::sha256(&expected)
        );
        assert!(pcr_digest(&[PcrSelection::new(alg::SHA256, &[1])], &values).is_err());
        assert!(pcr_digest(&[PcrSelection::new(alg::SHA1, &[0])], &values).is_err());
    }
}
