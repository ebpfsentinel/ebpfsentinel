//! Big-endian marshalling of TPM 2.0 structures: integers, `TPM2B` sized
//! buffers, handles, PCR selections, and the response codes a TPM answers.

use std::fmt;

/// What reading or speaking TPM structures can fail with.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes ended before the structure did.
    #[error("truncated: {needed} more bytes needed at offset {at}")]
    Truncated {
        /// Bytes the next field needed.
        needed: usize,
        /// Offset of that field.
        at: usize,
    },
    /// The structure ended before the bytes did.
    #[error("{0} bytes left after the structure")]
    Trailing(usize),
    /// A field holds a value the structure does not allow.
    #[error("malformed: {0}")]
    Malformed(String),
    /// The TPM refused the command.
    #[error("the TPM answered {0}")]
    Tpm(ResponseCode),
    /// The bytes did not reach the TPM, or its answer did not come back.
    #[error("TPM transport: {0}")]
    Io(#[from] std::io::Error),
}

impl Error {
    /// A [`Error::Malformed`] naming what was wrong.
    pub fn malformed(what: impl Into<String>) -> Self {
        Self::Malformed(what.into())
    }

    /// The TPM response code, when the TPM refused.
    #[must_use]
    pub fn response_code(&self) -> Option<ResponseCode> {
        match self {
            Self::Tpm(rc) => Some(*rc),
            _ => None,
        }
    }
}

/// A shorthand for this crate's results.
pub type Result<T> = std::result::Result<T, Error>;

/// Appends TPM structures to a buffer, big-endian.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append one byte.
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Append a `UINT16`.
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append a `UINT32` (a handle, a command code, attributes).
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append a `UINT64`.
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Append bytes as they are.
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    /// Append a `TPM2B`: a `UINT16` size, then the bytes.
    ///
    /// # Errors
    ///
    /// `v` is longer than a `UINT16` can say.
    pub fn tpm2b(&mut self, v: &[u8]) -> Result<&mut Self> {
        let size = u16::try_from(v.len())
            .map_err(|_| Error::malformed(format!("{} bytes do not fit a TPM2B", v.len())))?;
        self.u16(size);
        self.bytes(v);
        Ok(self)
    }

    /// Append a `TPML_PCR_SELECTION`.
    pub fn pcr_selections(&mut self, selections: &[PcrSelection]) -> &mut Self {
        self.u32(selections.len() as u32);
        for selection in selections {
            self.u16(selection.hash);
            let bitmap = selection.bitmap();
            self.u8(bitmap.len() as u8);
            self.bytes(&bitmap);
        }
        self
    }

    /// The bytes written so far.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// The buffer.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

/// Reads TPM structures from a byte slice, big-endian, refusing to read past
/// its end.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader at the start of `buf`.
    #[must_use]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Offset of the next byte.
    #[must_use]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes not read yet.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Take the next `n` bytes.
    ///
    /// # Errors
    ///
    /// Fewer than `n` bytes are left.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Truncated {
                needed: n - self.remaining(),
                at: self.pos,
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// The bytes read since offset `start`.
    #[must_use]
    pub fn since(&self, start: usize) -> &'a [u8] {
        &self.buf[start.min(self.pos)..self.pos]
    }

    /// Take every byte left.
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.buf[self.pos..];
        self.pos = self.buf.len();
        out
    }

    /// Take `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Read one byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    /// Read a `UINT16`.
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Read a `UINT32`.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Read a `UINT64`.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Read a little-endian `UINT16`, as event logs write them.
    pub fn u16_le(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    /// Read a little-endian `UINT32`, as event logs write them.
    pub fn u32_le(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Read a `TPM2B` and return its contents.
    pub fn tpm2b(&mut self) -> Result<&'a [u8]> {
        let size = self.u16()?;
        self.take(usize::from(size))
    }

    /// Read a `TPML_PCR_SELECTION`.
    pub fn pcr_selections(&mut self) -> Result<Vec<PcrSelection>> {
        let count = self.u32()?;
        // A TPM has a handful of banks; a count past that is not a selection.
        if count > 16 {
            return Err(Error::malformed(format!("{count} PCR banks selected")));
        }
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let hash = self.u16()?;
            let size = self.u8()?;
            let bitmap = self.take(usize::from(size))?;
            out.push(PcrSelection::from_bitmap(hash, bitmap));
        }
        Ok(out)
    }

    /// Require that every byte was read.
    ///
    /// # Errors
    ///
    /// Bytes are left over.
    pub fn finish(&self) -> Result<()> {
        match self.remaining() {
            0 => Ok(()),
            n => Err(Error::Trailing(n)),
        }
    }
}

/// One bank of a `TPML_PCR_SELECTION`: a hash algorithm and the PCR indexes
/// selected in it, ascending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcrSelection {
    /// The bank's hash algorithm (`TPM_ALG_ID`).
    pub hash: u16,
    /// Selected PCR indexes, ascending, each once.
    pub pcrs: Vec<u8>,
}

impl PcrSelection {
    /// A selection of `pcrs` in the `hash` bank; the order given does not
    /// matter.
    #[must_use]
    pub fn new(hash: u16, pcrs: &[u8]) -> Self {
        let mut pcrs = pcrs.to_vec();
        pcrs.sort_unstable();
        pcrs.dedup();
        Self { hash, pcrs }
    }

    fn from_bitmap(hash: u16, bitmap: &[u8]) -> Self {
        let mut pcrs = Vec::new();
        for (byte_index, byte) in bitmap.iter().enumerate() {
            for bit in 0..8u8 {
                if byte & (1 << bit) != 0 {
                    // A bitmap of at most 255 bytes names PCRs below 2040; a
                    // TPM has 24, and an index past 255 is not one.
                    if let Ok(index) = u8::try_from(byte_index * 8 + usize::from(bit)) {
                        pcrs.push(index);
                    }
                }
            }
        }
        Self { hash, pcrs }
    }

    /// The `pcrSelect` bitmap: at least three bytes, as every PC Client TPM
    /// expects for its 24 PCRs.
    #[must_use]
    pub fn bitmap(&self) -> Vec<u8> {
        let highest = self.pcrs.iter().copied().max().unwrap_or(0);
        let len = (usize::from(highest) / 8 + 1).max(3);
        let mut bitmap = vec![0u8; len];
        for &pcr in &self.pcrs {
            bitmap[usize::from(pcr) / 8] |= 1 << (pcr % 8);
        }
        bitmap
    }
}

/// A `TPM_RC` the TPM answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseCode(pub u32);

/// Response codes, as [`ResponseCode::base`] gives them.
pub mod rc {
    /// `TPM_RC_SUCCESS`.
    pub const SUCCESS: u32 = 0x000;
    /// `TPM_RC_INITIALIZE`: `TPM2_Startup` was never sent.
    pub const INITIALIZE: u32 = 0x100;
    /// `TPM_RC_FAILURE`: the TPM is in failure mode.
    pub const FAILURE: u32 = 0x101;
    /// `TPM_RC_DISABLED`.
    pub const DISABLED: u32 = 0x120;
    /// `TPM_RC_AUTH_MISSING`.
    pub const AUTH_MISSING: u32 = 0x125;
    /// `TPM_RC_POLICY`.
    pub const POLICY: u32 = 0x126;
    /// `TPM_RC_COMMAND_CODE`: the TPM does not implement the command.
    pub const COMMAND_CODE: u32 = 0x143;
    /// `TPM_RC_NV_LOCKED`.
    pub const NV_LOCKED: u32 = 0x148;
    /// `TPM_RC_NV_AUTHORIZATION`.
    pub const NV_AUTHORIZATION: u32 = 0x149;
    /// `TPM_RC_NV_UNINITIALIZED`.
    pub const NV_UNINITIALIZED: u32 = 0x14A;
    /// `TPM_RC_HIERARCHY`: the hierarchy is disabled.
    pub const HIERARCHY: u32 = 0x085;
    /// `TPM_RC_VALUE`.
    pub const VALUE: u32 = 0x084;
    /// `TPM_RC_HANDLE`: no object behind the handle.
    pub const HANDLE: u32 = 0x08B;
    /// `TPM_RC_AUTH_FAIL`: the authorization value was wrong.
    pub const AUTH_FAIL: u32 = 0x08E;
    /// `TPM_RC_SIZE`.
    pub const SIZE: u32 = 0x095;
    /// `TPM_RC_INTEGRITY`: a credential not made for this TPM's key.
    pub const INTEGRITY: u32 = 0x09F;
    /// `TPM_RC_BAD_AUTH`.
    pub const BAD_AUTH: u32 = 0x0A2;
    /// `TPM_RC_POLICY_FAIL`.
    pub const POLICY_FAIL: u32 = 0x09D;
    /// `TPM_RC_OBJECT_MEMORY`.
    pub const OBJECT_MEMORY: u32 = 0x902;
    /// `TPM_RC_SESSION_MEMORY`.
    pub const SESSION_MEMORY: u32 = 0x903;
    /// `TPM_RC_RETRY`.
    pub const RETRY: u32 = 0x922;
    /// `TPM_RC_LOCKOUT`: dictionary-attack lockout.
    pub const LOCKOUT: u32 = 0x921;
}

impl ResponseCode {
    /// The code without the handle, session or parameter number a format-one
    /// code carries, comparable with the [`rc`] constants.
    #[must_use]
    pub fn base(self) -> u32 {
        if self.0 & 0x080 != 0 {
            0x080 | (self.0 & 0x03F)
        } else {
            self.0 & 0xFFF
        }
    }

    /// Whether this is `code` (an [`rc`] constant), whatever handle, session
    /// or parameter it names.
    #[must_use]
    pub fn is(self, code: u32) -> bool {
        self.base() == code
    }

    /// Whether the TPM refused an authorization value: the hierarchy or the
    /// object carries a password the warden does not have.
    #[must_use]
    pub fn is_auth_failure(self) -> bool {
        self.is(rc::AUTH_FAIL) || self.is(rc::BAD_AUTH) || self.is(rc::LOCKOUT)
    }

    fn name(self) -> Option<&'static str> {
        Some(match self.base() {
            rc::SUCCESS => "TPM_RC_SUCCESS",
            rc::INITIALIZE => "TPM_RC_INITIALIZE",
            rc::FAILURE => "TPM_RC_FAILURE",
            rc::DISABLED => "TPM_RC_DISABLED",
            rc::AUTH_MISSING => "TPM_RC_AUTH_MISSING",
            rc::POLICY => "TPM_RC_POLICY",
            rc::COMMAND_CODE => "TPM_RC_COMMAND_CODE",
            rc::NV_LOCKED => "TPM_RC_NV_LOCKED",
            rc::NV_AUTHORIZATION => "TPM_RC_NV_AUTHORIZATION",
            rc::NV_UNINITIALIZED => "TPM_RC_NV_UNINITIALIZED",
            rc::HIERARCHY => "TPM_RC_HIERARCHY",
            rc::VALUE => "TPM_RC_VALUE",
            rc::HANDLE => "TPM_RC_HANDLE",
            rc::AUTH_FAIL => "TPM_RC_AUTH_FAIL",
            rc::SIZE => "TPM_RC_SIZE",
            rc::INTEGRITY => "TPM_RC_INTEGRITY",
            rc::BAD_AUTH => "TPM_RC_BAD_AUTH",
            rc::POLICY_FAIL => "TPM_RC_POLICY_FAIL",
            rc::OBJECT_MEMORY => "TPM_RC_OBJECT_MEMORY",
            rc::SESSION_MEMORY => "TPM_RC_SESSION_MEMORY",
            rc::RETRY => "TPM_RC_RETRY",
            rc::LOCKOUT => "TPM_RC_LOCKOUT",
            _ => return None,
        })
    }
}

impl fmt::Display for ResponseCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} (0x{:03x})", self.0),
            None => write!(f, "TPM_RC 0x{:03x}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_sized_buffers_are_big_endian() {
        let mut w = Writer::new();
        w.u8(0x01)
            .u16(0x0203)
            .u32(0x0405_0607)
            .u64(0x0809_0a0b_0c0d_0e0f);
        w.tpm2b(&[0xaa, 0xbb]).unwrap();
        assert_eq!(
            w.as_slice(),
            [
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x00, 0x02, 0xaa, 0xbb
            ]
        );
        let bytes = w.into_inner();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 0x01);
        assert_eq!(r.u16().unwrap(), 0x0203);
        assert_eq!(r.u32().unwrap(), 0x0405_0607);
        assert_eq!(r.u64().unwrap(), 0x0809_0a0b_0c0d_0e0f);
        assert_eq!(r.tpm2b().unwrap(), [0xaa, 0xbb]);
        r.finish().unwrap();
    }

    #[test]
    fn a_read_past_the_end_says_how_much_was_missing() {
        let mut r = Reader::new(&[0x00, 0x05, 0x01]);
        match r.tpm2b() {
            Err(Error::Truncated { needed, at }) => {
                assert_eq!((needed, at), (4, 2));
            }
            other => panic!("expected truncation, got {other:?}"),
        }
        assert!(matches!(
            Reader::new(&[1, 2]).finish(),
            Err(Error::Trailing(2))
        ));
    }

    #[test]
    fn a_pcr_selection_is_a_three_byte_bitmap_per_bank() {
        let selection = PcrSelection::new(crate::alg::SHA256, &[13, 0, 7, 10, 9, 0]);
        let mut w = Writer::new();
        w.pcr_selections(std::slice::from_ref(&selection));
        // count 1, sha256, sizeofSelect 3, PCR 0+7 | 9+10+13 | none.
        assert_eq!(
            w.as_slice(),
            [
                0,
                0,
                0,
                1,
                0x00,
                0x0b,
                3,
                0b1000_0001,
                0b0010_0110,
                0b0000_0000
            ]
        );
        let bytes = w.into_inner();
        let read = Reader::new(&bytes).pcr_selections().unwrap();
        assert_eq!(
            read,
            vec![PcrSelection::new(crate::alg::SHA256, &[0, 7, 9, 10, 13])]
        );
    }

    #[test]
    fn response_codes_compare_without_their_handle_or_session_number() {
        // TPM_RC_HANDLE on handle 1, as `ReadPublic` answers an empty handle.
        assert!(ResponseCode(0x18b).is(rc::HANDLE));
        // TPM_RC_AUTH_FAIL on session 1, as a wrong hierarchy password answers.
        let auth = ResponseCode(0x98e);
        assert!(auth.is(rc::AUTH_FAIL));
        assert!(auth.is_auth_failure());
        assert!(ResponseCode(0x921).is_auth_failure());
        assert!(ResponseCode(0x100).is(rc::INITIALIZE));
        assert_eq!(ResponseCode(0x98e).to_string(), "TPM_RC_AUTH_FAIL (0x98e)");
        assert_eq!(ResponseCode(0x9ff).to_string(), "TPM_RC 0x9ff");
    }
}
