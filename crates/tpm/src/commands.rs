//! The eleven commands the warden sends, marshalled by hand, and their
//! answers. Nothing else is ever sent: no persistent handle is made or
//! evicted, no NV index defined or written, no hierarchy changed.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::alg;
use crate::marshal::{Error, PcrSelection, Reader, ResponseCode, Result, Writer};
use crate::public::TpmtPublic;

/// Handles the warden names.
pub mod handle {
    /// `TPM_RH_OWNER`.
    pub const RH_OWNER: u32 = 0x4000_0001;
    /// `TPM_RH_NULL`.
    pub const RH_NULL: u32 = 0x4000_0007;
    /// `TPM_RS_PW`: the password session.
    pub const RS_PW: u32 = 0x4000_0009;
    /// `TPM_RH_ENDORSEMENT`.
    pub const RH_ENDORSEMENT: u32 = 0x4000_000B;
    /// Where the TCG provisioning guidance keeps the RSA 2048 EK.
    pub const EK_RSA_PERSISTENT: u32 = 0x8101_0001;
    /// Where the TCG provisioning guidance keeps the ECC P-256 EK.
    pub const EK_ECC_PERSISTENT: u32 = 0x8101_0002;
    /// NV index of the RSA 2048 EK certificate.
    pub const EK_CERT_RSA_NV: u32 = 0x01C0_0002;
    /// NV index of the ECC P-256 EK certificate.
    pub const EK_CERT_ECC_NV: u32 = 0x01C0_000A;
}

/// Command codes (`TPM_CC`).
mod cc {
    pub const NV_READ: u32 = 0x0000_014E;
    pub const POLICY_SECRET: u32 = 0x0000_0151;
    pub const QUOTE: u32 = 0x0000_0158;
    pub const CREATE_PRIMARY: u32 = 0x0000_0131;
    pub const ACTIVATE_CREDENTIAL: u32 = 0x0000_0147;
    pub const FLUSH_CONTEXT: u32 = 0x0000_0165;
    pub const NV_READ_PUBLIC: u32 = 0x0000_0169;
    pub const READ_PUBLIC: u32 = 0x0000_0173;
    pub const START_AUTH_SESSION: u32 = 0x0000_0176;
    pub const PCR_READ: u32 = 0x0000_017E;
    pub const PCR_EXTEND: u32 = 0x0000_0182;
}

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const HEADER_LEN: usize = 10;

/// Largest answer read: the reference implementation's buffers are 4 KiB.
const MAX_RESPONSE: usize = 1 << 16;

/// Bytes read from an NV index per `NV_Read`: below every TPM's
/// `MAX_NV_BUFFER_SIZE`.
const NV_CHUNK: u16 = 512;

/// `TPMA_NV_OWNERREAD`.
const NV_OWNERREAD: u32 = 1 << 17;
/// `TPMA_NV_AUTHREAD`.
const NV_AUTHREAD: u32 = 1 << 18;

/// `TPM_SE_POLICY`.
const SE_POLICY: u8 = 0x01;
/// `continueSession`.
const CONTINUE_SESSION: u8 = 0x01;

/// A byte stream carrying one command and its answer at a time.
pub trait Transport {
    /// Send `command` whole and read its whole answer.
    ///
    /// # Errors
    ///
    /// The stream failed, or the answer's header is malformed.
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>>;
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        (**self).exchange(command)
    }
}

/// A transport over any `Read + Write`: the kernel resource manager
/// (`/dev/tpmrm0`, which takes a command in one write and answers it in
/// reads) or a swtpm `--server type=unixio` socket.
pub struct Stream<T> {
    inner: T,
}

impl<T: Read + Write> Stream<T> {
    /// Speak over `inner`.
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: Read + Write> Transport for Stream<T> {
    fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        self.inner.write_all(command)?;
        self.inner.flush()?;
        let mut answer = vec![0u8; HEADER_LEN];
        self.inner.read_exact(&mut answer)?;
        let size = u32::from_be_bytes([answer[2], answer[3], answer[4], answer[5]]) as usize;
        if !(HEADER_LEN..=MAX_RESPONSE).contains(&size) {
            return Err(Error::malformed(format!("an answer of {size} bytes")));
        }
        answer.resize(size, 0);
        self.inner.read_exact(&mut answer[HEADER_LEN..])?;
        Ok(answer)
    }
}

/// One authorisation in a command's authorisation area.
struct Auth {
    handle: u32,
    attributes: u8,
}

impl Auth {
    /// The password session with the empty password.
    const PASSWORD: Self = Self {
        handle: handle::RS_PW,
        attributes: CONTINUE_SESSION,
    };

    /// A policy session already satisfied, used once: no nonce, no HMAC
    /// (the policy asks for no auth value), flushed by the TPM on success.
    fn policy(session: u32) -> Self {
        Self {
            handle: session,
            attributes: 0,
        }
    }
}

/// An object the TPM created or holds, with its public area and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The handle, transient or persistent.
    pub handle: u32,
    /// The public area.
    pub public: TpmtPublic,
    /// The name the TPM computed.
    pub name: Vec<u8>,
}

/// A quote as the TPM answered it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quoted {
    /// The `TPMS_ATTEST` bytes (the contents of `TPM2B_ATTEST`).
    pub attest: Vec<u8>,
    /// The `TPMT_SIGNATURE` bytes.
    pub signature: Vec<u8>,
}

/// An NV index's public area, as far as reading it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NvPublic {
    /// The index.
    pub index: u32,
    /// `TPMA_NV`.
    pub attributes: u32,
    /// The size of the data.
    pub data_size: u16,
}

/// A TPM spoken to over `T`.
pub struct Tpm<T> {
    transport: T,
}

impl<T: Transport> Tpm<T> {
    /// Speak over `transport`.
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// `TPM2_CreatePrimary` under `hierarchy` with the empty password, from
    /// `template` (a `TPMT_PUBLIC`).
    ///
    /// # Errors
    ///
    /// The TPM refused, or the answer is malformed.
    pub fn create_primary(&mut self, hierarchy: u32, template: &[u8]) -> Result<Object> {
        let mut params = Writer::new();
        // inSensitive: an empty userAuth and an empty data.
        params.u16(4).u16(0).u16(0);
        params.tpm2b(template)?;
        // outsideInfo, creationPCR.
        params.u16(0).u32(0);
        let answer = self.run(
            cc::CREATE_PRIMARY,
            &[hierarchy],
            &[Auth::PASSWORD],
            params.as_slice(),
            1,
        )?;
        let mut r = Reader::new(&answer.params);
        let public = TpmtPublic::parse(r.tpm2b()?)?;
        let _creation_data = r.tpm2b()?;
        let _creation_hash = r.tpm2b()?;
        let _ticket_tag = r.u16()?;
        let _ticket_hierarchy = r.u32()?;
        let _ticket_digest = r.tpm2b()?;
        let name = r.tpm2b()?.to_vec();
        r.finish()?;
        Ok(Object {
            handle: answer.handles[0],
            public,
            name,
        })
    }

    /// `TPM2_ReadPublic`: the public area and name of a loaded or persistent
    /// object.
    ///
    /// # Errors
    ///
    /// The TPM refused (`TPM_RC_HANDLE` when nothing is there), or the
    /// answer is malformed.
    pub fn read_public(&mut self, object: u32) -> Result<Object> {
        let answer = self.run(cc::READ_PUBLIC, &[object], &[], &[], 0)?;
        let mut r = Reader::new(&answer.params);
        let public = TpmtPublic::parse(r.tpm2b()?)?;
        let name = r.tpm2b()?.to_vec();
        let _qualified_name = r.tpm2b()?;
        r.finish()?;
        Ok(Object {
            handle: object,
            public,
            name,
        })
    }

    /// `TPM2_FlushContext`: unload a transient object or a session.
    ///
    /// # Errors
    ///
    /// The TPM refused.
    pub fn flush_context(&mut self, object: u32) -> Result<()> {
        let mut params = Writer::new();
        params.u32(object);
        self.run(cc::FLUSH_CONTEXT, &[], &[], params.as_slice(), 0)
            .map(drop)
    }

    /// `TPM2_PCR_Extend` of the SHA-256 bank of `pcr` with `digest`.
    ///
    /// # Errors
    ///
    /// The TPM refused (a PCR locality 0 may not extend, a bank not
    /// allocated).
    pub fn pcr_extend(&mut self, pcr: u8, digest: &[u8; 32]) -> Result<()> {
        let mut params = Writer::new();
        params.u32(1).u16(alg::SHA256).bytes(digest);
        self.run(
            cc::PCR_EXTEND,
            &[u32::from(pcr)],
            &[Auth::PASSWORD],
            params.as_slice(),
            0,
        )
        .map(drop)
    }

    /// `TPM2_PCR_Read` of the SHA-256 bank of `pcrs`, as many times as the
    /// TPM needs (it answers at most eight digests at once). The values come
    /// back in ascending PCR order.
    ///
    /// # Errors
    ///
    /// The TPM refused, left a PCR unanswered (the bank is not allocated),
    /// or answered a digest that is not 32 bytes.
    pub fn pcr_read(&mut self, pcrs: &[u8]) -> Result<Vec<(u8, [u8; 32])>> {
        let mut pending = PcrSelection::new(alg::SHA256, pcrs).pcrs;
        let mut values = Vec::with_capacity(pending.len());
        while !pending.is_empty() {
            let mut params = Writer::new();
            params.pcr_selections(&[PcrSelection::new(alg::SHA256, &pending)]);
            let answer = self.run(cc::PCR_READ, &[], &[], params.as_slice(), 0)?;
            let mut r = Reader::new(&answer.params);
            let _update_counter = r.u32()?;
            let selected = r.pcr_selections()?;
            let count = r.u32()? as usize;
            let answered: Vec<u8> = selected
                .iter()
                .filter(|s| s.hash == alg::SHA256)
                .flat_map(|s| s.pcrs.iter().copied())
                .collect();
            if answered.len() != count || selected.iter().any(|s| s.hash != alg::SHA256) {
                return Err(Error::malformed(format!(
                    "PCR_Read answered {count} digests for {} selected PCRs",
                    answered.len()
                )));
            }
            if answered.is_empty() {
                return Err(Error::malformed(format!(
                    "PCR_Read answered none of PCRs {pending:?}: is the SHA-256 bank allocated?"
                )));
            }
            for pcr in answered {
                let digest: [u8; 32] = r
                    .tpm2b()?
                    .try_into()
                    .map_err(|_| Error::malformed("a SHA-256 PCR value that is not 32 bytes"))?;
                if !pending.contains(&pcr) {
                    return Err(Error::malformed(format!(
                        "PCR_Read answered PCR {pcr}, not asked"
                    )));
                }
                pending.retain(|p| *p != pcr);
                values.push((pcr, digest));
            }
            r.finish()?;
        }
        values.sort_unstable_by_key(|(pcr, _)| *pcr);
        Ok(values)
    }

    /// `TPM2_Quote` by `key` over the SHA-256 bank of `pcrs`, with
    /// `qualifying_data` (the reader's nonce) signed in, under the key's own
    /// scheme.
    ///
    /// # Errors
    ///
    /// The TPM refused, or the answer is malformed.
    pub fn quote(&mut self, key: u32, qualifying_data: &[u8], pcrs: &[u8]) -> Result<Quoted> {
        let mut params = Writer::new();
        params.tpm2b(qualifying_data)?;
        params.u16(alg::NULL);
        if pcrs.is_empty() {
            params.u32(0);
        } else {
            params.pcr_selections(&[PcrSelection::new(alg::SHA256, pcrs)]);
        }
        let answer = self.run(cc::QUOTE, &[key], &[Auth::PASSWORD], params.as_slice(), 0)?;
        let mut r = Reader::new(&answer.params);
        let attest = r.tpm2b()?.to_vec();
        let signature = r.rest().to_vec();
        if signature.is_empty() {
            return Err(Error::malformed("a quote without a signature"));
        }
        Ok(Quoted { attest, signature })
    }

    /// `TPM2_NV_ReadPublic`.
    ///
    /// # Errors
    ///
    /// The TPM refused (`TPM_RC_HANDLE` when the index is not defined), or
    /// the answer is malformed.
    pub fn nv_read_public(&mut self, index: u32) -> Result<NvPublic> {
        let answer = self.run(cc::NV_READ_PUBLIC, &[index], &[], &[], 0)?;
        let mut r = Reader::new(&answer.params);
        let mut nv = Reader::new(r.tpm2b()?);
        let read_index = nv.u32()?;
        let _name_alg = nv.u16()?;
        let attributes = nv.u32()?;
        let _auth_policy = nv.tpm2b()?;
        let data_size = nv.u16()?;
        nv.finish()?;
        let _name = r.tpm2b()?;
        r.finish()?;
        if read_index != index {
            return Err(Error::malformed(format!(
                "NV_ReadPublic of 0x{index:08x} answered 0x{read_index:08x}"
            )));
        }
        Ok(NvPublic {
            index,
            attributes,
            data_size,
        })
    }

    /// `TPM2_NV_Read` of the whole of `nv`, in chunks, authorised by the
    /// index itself when it allows (`AUTHREAD`), else by the owner
    /// (`OWNERREAD`), both with the empty password.
    ///
    /// # Errors
    ///
    /// The index allows neither, the TPM refused, or an answer is short.
    pub fn nv_read(&mut self, nv: &NvPublic) -> Result<Vec<u8>> {
        let auth = if nv.attributes & NV_AUTHREAD != 0 {
            nv.index
        } else if nv.attributes & NV_OWNERREAD != 0 {
            handle::RH_OWNER
        } else {
            return Err(Error::malformed(format!(
                "NV index 0x{:08x} is readable neither by its own auth nor by the owner",
                nv.index
            )));
        };
        let mut data = Vec::with_capacity(usize::from(nv.data_size));
        while data.len() < usize::from(nv.data_size) {
            let offset = data.len() as u16;
            let size = (nv.data_size - offset).min(NV_CHUNK);
            let mut params = Writer::new();
            params.u16(size).u16(offset);
            let answer = self.run(
                cc::NV_READ,
                &[auth, nv.index],
                &[Auth::PASSWORD],
                params.as_slice(),
                0,
            )?;
            let mut r = Reader::new(&answer.params);
            let chunk = r.tpm2b()?;
            r.finish()?;
            if chunk.len() != usize::from(size) {
                return Err(Error::malformed(format!(
                    "NV_Read asked {size} bytes and answered {}",
                    chunk.len()
                )));
            }
            data.extend_from_slice(chunk);
        }
        Ok(data)
    }

    /// `TPM2_StartAuthSession` of an unbound, unsalted SHA-256 policy
    /// session. Its handle is returned.
    ///
    /// # Errors
    ///
    /// The TPM refused (`TPM_RC_SESSION_MEMORY` when every slot is taken).
    pub fn start_policy_session(&mut self) -> Result<u32> {
        let mut params = Writer::new();
        params.tpm2b(&nonce_caller())?;
        // salt, sessionType, symmetric, authHash.
        params.u16(0).u8(SE_POLICY).u16(alg::NULL).u16(alg::SHA256);
        let answer = self.run(
            cc::START_AUTH_SESSION,
            &[handle::RH_NULL, handle::RH_NULL],
            &[],
            params.as_slice(),
            1,
        )?;
        let mut r = Reader::new(&answer.params);
        let _nonce_tpm = r.tpm2b()?;
        r.finish()?;
        Ok(answer.handles[0])
    }

    /// `TPM2_PolicySecret` of `session` on the endorsement hierarchy with
    /// the empty password: the EK's policy A.
    ///
    /// # Errors
    ///
    /// The TPM refused: an authorisation failure means the endorsement
    /// hierarchy has a password.
    pub fn policy_secret_endorsement(&mut self, session: u32) -> Result<()> {
        let mut params = Writer::new();
        // nonceTPM, cpHashA, policyRef, expiration.
        params.u16(0).u16(0).u16(0).u32(0);
        self.run(
            cc::POLICY_SECRET,
            &[handle::RH_ENDORSEMENT, session],
            &[Auth::PASSWORD],
            params.as_slice(),
            0,
        )
        .map(drop)
    }

    /// `TPM2_ActivateCredential`: `ek` decrypts `encrypted_secret`, and the
    /// credential in `credential_blob` is released only when it was made for
    /// `key`'s name. `session` must already satisfy the EK's policy; the TPM
    /// flushes it on success.
    ///
    /// `credential_blob` is the contents of a `TPM2B_ID_OBJECT` and
    /// `encrypted_secret` of a `TPM2B_ENCRYPTED_SECRET`, both without their
    /// size prefix.
    ///
    /// # Errors
    ///
    /// The TPM refused (`TPM_RC_INTEGRITY` for a credential made for another
    /// key or EK).
    pub fn activate_credential(
        &mut self,
        key: u32,
        ek: u32,
        session: u32,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>> {
        let mut params = Writer::new();
        params.tpm2b(credential_blob)?.tpm2b(encrypted_secret)?;
        let answer = self.run(
            cc::ACTIVATE_CREDENTIAL,
            &[key, ek],
            &[Auth::PASSWORD, Auth::policy(session)],
            params.as_slice(),
            0,
        )?;
        let mut r = Reader::new(&answer.params);
        let secret = r.tpm2b()?.to_vec();
        r.finish()?;
        Ok(secret)
    }

    /// The whole credential activation: a policy session, the EK's policy,
    /// then `ActivateCredential`. The session is flushed when anything
    /// fails after it was started.
    ///
    /// # Errors
    ///
    /// Any of the three commands failed.
    pub fn activate_credential_with_ek(
        &mut self,
        key: u32,
        ek: u32,
        credential_blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>> {
        let session = self.start_policy_session()?;
        let result = self.policy_secret_endorsement(session).and_then(|()| {
            self.activate_credential(key, ek, session, credential_blob, encrypted_secret)
        });
        if result.is_err() {
            // The session outlives a failed command; its slot is given back.
            let _ = self.flush_context(session);
        }
        result
    }

    fn run(
        &mut self,
        code: u32,
        handles: &[u32],
        auths: &[Auth],
        params: &[u8],
        response_handles: usize,
    ) -> Result<Answer> {
        let command = marshal_command(code, handles, auths, params);
        let bytes = self.transport.exchange(&command)?;
        parse_answer(&bytes, response_handles)
    }
}

/// An answer past its header: its handles and its parameter area.
struct Answer {
    handles: Vec<u32>,
    params: Vec<u8>,
}

fn marshal_command(code: u32, handles: &[u32], auths: &[Auth], params: &[u8]) -> Vec<u8> {
    let mut body = Writer::new();
    for h in handles {
        body.u32(*h);
    }
    if !auths.is_empty() {
        let mut area = Writer::new();
        for auth in auths {
            // nonceCaller and hmac empty: the empty password, or a policy
            // session that asks for no auth value.
            area.u32(auth.handle).u16(0).u8(auth.attributes).u16(0);
        }
        let area = area.into_inner();
        body.u32(area.len() as u32).bytes(&area);
    }
    body.bytes(params);
    let body = body.into_inner();
    let mut command = Writer::new();
    command
        .u16(if auths.is_empty() {
            ST_NO_SESSIONS
        } else {
            ST_SESSIONS
        })
        .u32((HEADER_LEN + body.len()) as u32)
        .u32(code)
        .bytes(&body);
    command.into_inner()
}

fn parse_answer(bytes: &[u8], response_handles: usize) -> Result<Answer> {
    let mut r = Reader::new(bytes);
    let tag = r.u16()?;
    let size = r.u32()? as usize;
    let code = r.u32()?;
    if size != bytes.len() {
        return Err(Error::malformed(format!(
            "an answer of {} bytes says {size}",
            bytes.len()
        )));
    }
    if code != 0 {
        return Err(Error::Tpm(ResponseCode(code)));
    }
    let handles = (0..response_handles)
        .map(|_| r.u32())
        .collect::<Result<Vec<_>>>()?;
    let params = match tag {
        ST_SESSIONS => {
            let len = r.u32()? as usize;
            // The authorisation answers after the parameters are not read:
            // a password or a policy without HMAC carries nothing to check.
            r.take(len)?.to_vec()
        }
        ST_NO_SESSIONS => r.rest().to_vec(),
        other => return Err(Error::malformed(format!("answer tag 0x{other:04x}"))),
    };
    Ok(Answer { handles, params })
}

/// A fresh `nonceCaller` for a policy session: the session is unbound and
/// unsalted, so the nonce only has to differ between sessions.
fn nonce_caller() -> [u8; 32] {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut seed = Vec::with_capacity(32);
    seed.extend_from_slice(&nanos.to_be_bytes());
    seed.extend_from_slice(&std::process::id().to_be_bytes());
    seed.extend_from_slice(&COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    crate::sha256(&seed)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::marshal::rc;
    use crate::public;

    /// A TPM that checks the commands it is sent against what is expected,
    /// and answers what it was given.
    #[derive(Default)]
    struct Scripted {
        exchanges: VecDeque<(Option<Vec<u8>>, Vec<u8>)>,
        sent: Vec<Vec<u8>>,
    }

    impl Scripted {
        fn expect(mut self, command: Vec<u8>, answer: Vec<u8>) -> Self {
            self.exchanges.push_back((Some(command), answer));
            self
        }

        fn answer(mut self, answer: Vec<u8>) -> Self {
            self.exchanges.push_back((None, answer));
            self
        }
    }

    impl Transport for Scripted {
        fn exchange(&mut self, command: &[u8]) -> Result<Vec<u8>> {
            self.sent.push(command.to_vec());
            let (expected, answer) = self.exchanges.pop_front().expect("an exchange too many");
            if let Some(expected) = expected {
                assert_eq!(hex(command), hex(&expected));
            }
            Ok(answer)
        }
    }

    fn hex(bytes: &[u8]) -> String {
        crate::hex::encode(bytes)
    }

    fn answer(tag: u16, handles: &[u32], params: &[u8]) -> Vec<u8> {
        let mut body = Writer::new();
        for h in handles {
            body.u32(*h);
        }
        if tag == ST_SESSIONS {
            body.u32(params.len() as u32).bytes(params);
            // One password authorisation answer: nonce, attributes, hmac.
            body.u16(0).u8(CONTINUE_SESSION).u16(0);
        } else {
            body.bytes(params);
        }
        let body = body.into_inner();
        let mut w = Writer::new();
        w.u16(tag)
            .u32((HEADER_LEN + body.len()) as u32)
            .u32(0)
            .bytes(&body);
        w.into_inner()
    }

    fn failure(code: u32) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(ST_NO_SESSIONS).u32(10).u32(code);
        w.into_inner()
    }

    #[test]
    fn flush_context_is_the_handle_as_a_parameter() {
        let command = vec![
            0x80, 0x01, 0, 0, 0, 0x0e, 0, 0, 0x01, 0x65, 0x80, 0, 0, 0x01,
        ];
        let mut tpm =
            Tpm::new(Scripted::default().expect(command, answer(ST_NO_SESSIONS, &[], &[])));
        tpm.flush_context(0x8000_0001).unwrap();
    }

    #[test]
    fn pcr_extend_carries_a_password_and_the_sha256_digest() {
        let mut command = vec![
            0x80, 0x02, 0, 0, 0, 0x41, 0, 0, 0x01, 0x82, // header
            0, 0, 0, 13, // pcrHandle
            0, 0, 0, 9, 0x40, 0, 0, 0x09, 0, 0, 0x01, 0, 0, // password authorisation
            0, 0, 0, 1, 0, 0x0b, // one SHA-256 digest
        ];
        command.extend_from_slice(&[0xab; 32]);
        let mut tpm = Tpm::new(Scripted::default().expect(command, answer(ST_SESSIONS, &[], &[])));
        tpm.pcr_extend(13, &[0xab; 32]).unwrap();
    }

    #[test]
    fn a_tpm_error_is_its_response_code() {
        let mut tpm = Tpm::new(Scripted::default().answer(failure(0x98e)));
        let err = tpm.pcr_extend(13, &[0; 32]).unwrap_err();
        let code = err.response_code().unwrap();
        assert!(code.is_auth_failure());
        assert!(code.is(rc::AUTH_FAIL));
    }

    #[test]
    fn pcr_read_asks_again_until_every_pcr_is_answered() {
        let pcrs = crate::quoted_pcrs(13);
        let reply = |answered: &[u8]| {
            let mut p = Writer::new();
            p.u32(7)
                .pcr_selections(&[PcrSelection::new(alg::SHA256, answered)]);
            p.u32(answered.len() as u32);
            for pcr in answered {
                p.tpm2b(&[*pcr; 32]).unwrap();
            }
            answer(ST_NO_SESSIONS, &[], p.as_slice())
        };
        let mut second = Writer::new();
        second.pcr_selections(&[PcrSelection::new(alg::SHA256, &[9, 10, 13])]);
        let mut second_command = vec![0x80, 0x01, 0, 0, 0, 0, 0, 0, 0x01, 0x7e];
        second_command.extend_from_slice(second.as_slice());
        let len = second_command.len() as u32;
        second_command[2..6].copy_from_slice(&len.to_be_bytes());
        let scripted = Scripted::default()
            .answer(reply(&[0, 1, 2, 3, 4, 5, 6, 7]))
            .expect(second_command, reply(&[9, 10, 13]));
        let mut tpm = Tpm::new(scripted);
        let values = tpm.pcr_read(&pcrs).unwrap();
        assert_eq!(values.iter().map(|(p, _)| *p).collect::<Vec<_>>(), pcrs);
        assert!(values.iter().all(|(p, v)| *v == [*p; 32]));
    }

    #[test]
    fn pcr_read_of_an_unallocated_bank_is_refused() {
        let mut p = Writer::new();
        p.u32(7).u32(0).u32(0);
        let mut tpm =
            Tpm::new(Scripted::default().answer(answer(ST_NO_SESSIONS, &[], p.as_slice())));
        assert!(
            tpm.pcr_read(&[13])
                .unwrap_err()
                .to_string()
                .contains("allocated")
        );
    }

    #[test]
    fn create_primary_gives_the_handle_public_area_and_name() {
        let template = public::ak_template();
        let parsed = TpmtPublic::parse(&template).unwrap();
        let name = parsed.name().unwrap();
        let mut p = Writer::new();
        p.tpm2b(&template).unwrap();
        p.tpm2b(&[1; 10]).unwrap().tpm2b(&[2; 32]).unwrap();
        p.u16(0x8021)
            .u32(handle::RH_ENDORSEMENT)
            .tpm2b(&[3; 32])
            .unwrap();
        p.tpm2b(&name).unwrap();
        let scripted =
            Scripted::default().answer(answer(ST_SESSIONS, &[0x8000_0000], p.as_slice()));
        let mut tpm = Tpm::new(scripted);
        let ak = tpm
            .create_primary(handle::RH_ENDORSEMENT, &template)
            .unwrap();
        assert_eq!(ak.handle, 0x8000_0000);
        assert_eq!(ak.public, parsed);
        assert_eq!(ak.name, name);
        let sent = &tpm.transport.sent[0];
        // Endorsement hierarchy, then a password authorisation.
        assert_eq!(&sent[10..14], &handle::RH_ENDORSEMENT.to_be_bytes());
        assert_eq!(&sent[18..22], &handle::RS_PW.to_be_bytes());
        // inSensitive is two empty buffers, then the template.
        assert_eq!(&sent[27..31], &[0, 4, 0, 0]);
    }

    #[test]
    fn quote_gives_the_attestation_and_the_signature_bytes() {
        let attest = crate::attest::tests::quote_bytes(&[9; 32], 3, &[0; 32]);
        let mut signature = Writer::new();
        signature
            .u16(alg::ECDSA)
            .u16(alg::SHA256)
            .tpm2b(&[1; 32])
            .unwrap()
            .tpm2b(&[2; 32])
            .unwrap();
        let mut p = Writer::new();
        p.tpm2b(&attest).unwrap().bytes(signature.as_slice());
        let mut tpm = Tpm::new(Scripted::default().answer(answer(ST_SESSIONS, &[], p.as_slice())));
        let quoted = tpm
            .quote(0x8000_0000, &[9; 32], &crate::quoted_pcrs(13))
            .unwrap();
        assert_eq!(quoted.attest, attest);
        assert_eq!(quoted.signature, signature.as_slice());
        crate::signature::TpmtSignature::parse(&quoted.signature).unwrap();
    }

    #[test]
    fn nv_read_goes_by_chunks_with_the_index_as_its_own_auth() {
        let nv = NvPublic {
            index: handle::EK_CERT_ECC_NV,
            attributes: NV_AUTHREAD | NV_OWNERREAD,
            data_size: 700,
        };
        let chunk = |len: usize, byte: u8| {
            let mut p = Writer::new();
            p.tpm2b(&vec![byte; len]).unwrap();
            answer(ST_SESSIONS, &[], p.as_slice())
        };
        let mut tpm = Tpm::new(
            Scripted::default()
                .answer(chunk(512, 1))
                .answer(chunk(188, 2)),
        );
        let data = tpm.nv_read(&nv).unwrap();
        assert_eq!(data.len(), 700);
        assert_eq!((data[0], data[699]), (1, 2));
        let second = &tpm.transport.sent[1];
        assert_eq!(&second[10..14], &handle::EK_CERT_ECC_NV.to_be_bytes());
        // size 188 at offset 512.
        assert_eq!(&second[second.len() - 4..], &[0, 188, 2, 0]);
        let owner_only = NvPublic {
            attributes: NV_OWNERREAD,
            ..nv
        };
        let mut tpm = Tpm::new(
            Scripted::default()
                .answer(chunk(512, 1))
                .answer(chunk(188, 2)),
        );
        tpm.nv_read(&owner_only).unwrap();
        assert_eq!(
            &tpm.transport.sent[0][10..14],
            &handle::RH_OWNER.to_be_bytes()
        );
        assert!(
            Tpm::new(Scripted::default())
                .nv_read(&NvPublic {
                    attributes: 0,
                    ..nv
                })
                .is_err()
        );
    }

    #[test]
    fn nv_read_public_gives_the_attributes_and_size() {
        let mut area = Writer::new();
        area.u32(handle::EK_CERT_RSA_NV)
            .u16(alg::SHA256)
            .u32(NV_AUTHREAD)
            .u16(0)
            .u16(1024);
        let mut p = Writer::new();
        p.tpm2b(area.as_slice()).unwrap().tpm2b(&[0; 34]).unwrap();
        let mut tpm =
            Tpm::new(Scripted::default().answer(answer(ST_NO_SESSIONS, &[], p.as_slice())));
        let nv = tpm.nv_read_public(handle::EK_CERT_RSA_NV).unwrap();
        assert_eq!((nv.attributes, nv.data_size), (NV_AUTHREAD, 1024));
        let mut tpm =
            Tpm::new(Scripted::default().answer(answer(ST_NO_SESSIONS, &[], p.as_slice())));
        assert!(tpm.nv_read_public(handle::EK_CERT_ECC_NV).is_err());
    }

    #[test]
    fn activation_runs_a_policy_session_and_flushes_it_on_failure() {
        let mut session = Writer::new();
        session.tpm2b(&[5; 32]).unwrap();
        let mut secret = Writer::new();
        secret.tpm2b(b"sixteen byte key").unwrap();
        let scripted = Scripted::default()
            .answer(answer(ST_NO_SESSIONS, &[0x0300_0000], session.as_slice()))
            .answer(answer(
                ST_SESSIONS,
                &[],
                &[0, 0, 0x80, 0x23, 0x40, 0, 0, 0x07, 0, 0],
            ))
            .answer(answer(ST_SESSIONS, &[], secret.as_slice()));
        let mut tpm = Tpm::new(scripted);
        let released = tpm
            .activate_credential_with_ek(0x8000_0000, 0x8000_0001, &[1; 68], &[2; 256])
            .unwrap();
        assert_eq!(released, b"sixteen byte key");
        let activate = &tpm.transport.sent[2];
        // Two authorisations: the AK's password, then the policy session.
        assert_eq!(&activate[18..22], &[0, 0, 0, 18]);
        assert_eq!(&activate[31..35], &[0x03, 0, 0, 0]);
        let scripted = Scripted::default()
            .answer(answer(ST_NO_SESSIONS, &[0x0300_0000], session.as_slice()))
            .answer(failure(0x9a2))
            .expect(
                vec![0x80, 0x01, 0, 0, 0, 0x0e, 0, 0, 0x01, 0x65, 0x03, 0, 0, 0],
                answer(ST_NO_SESSIONS, &[], &[]),
            );
        let mut tpm = Tpm::new(scripted);
        let err = tpm
            .activate_credential_with_ek(0x8000_0000, 0x8000_0001, &[1; 68], &[2; 256])
            .unwrap_err();
        assert!(err.response_code().unwrap().is_auth_failure());
        assert_eq!(tpm.transport.sent.len(), 3);
    }

    #[test]
    fn a_stream_reads_exactly_the_answer_it_announces() {
        struct Pipe {
            answer: std::io::Cursor<Vec<u8>>,
            written: Vec<u8>,
        }
        impl Read for Pipe {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                // One byte at a time, as a socket may.
                let n = buf.len().min(1);
                self.answer.read(&mut buf[..n])
            }
        }
        impl Write for Pipe {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut bytes = answer(ST_NO_SESSIONS, &[], &[1, 2, 3]);
        let expected = bytes.clone();
        bytes.extend_from_slice(&[0xee; 4]);
        let mut stream = Stream::new(Pipe {
            answer: std::io::Cursor::new(bytes),
            written: Vec::new(),
        });
        assert_eq!(stream.exchange(&[1, 2]).unwrap(), expected);
        assert_eq!(stream.inner.written, [1, 2]);
        let mut short = Stream::new(Pipe {
            answer: std::io::Cursor::new(vec![0x80, 1, 0, 0, 0, 4, 0, 0, 0, 0]),
            written: Vec::new(),
        });
        assert!(short.exchange(&[]).is_err());
    }

    #[test]
    fn nonces_differ_between_sessions() {
        assert_ne!(nonce_caller(), nonce_caller());
    }
}

/// The commands against a real TPM: swtpm, started by the test runner with
/// `--server type=unixio,path=<socket> --flags not-need-init,startup-clear`,
/// its path in `TPM_TEST_SWTPM_SOCKET`. Without it these tests report doing
/// nothing. No test opens a host TPM.
#[cfg(test)]
mod swtpm_tests {
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::attest::TpmsAttest;
    use crate::public;
    use crate::signature::TpmtSignature;

    fn swtpm() -> Option<Tpm<Stream<UnixStream>>> {
        let Ok(path) = std::env::var("TPM_TEST_SWTPM_SOCKET") else {
            eprintln!("TPM_TEST_SWTPM_SOCKET unset: the swtpm suite did nothing");
            return None;
        };
        Some(Tpm::new(Stream::new(UnixStream::connect(path).unwrap())))
    }

    #[test]
    fn the_ak_is_the_same_key_at_every_creation_and_its_quote_carries_the_nonce() {
        let Some(mut tpm) = swtpm() else { return };
        let template = public::ak_template();
        let ak = tpm
            .create_primary(handle::RH_ENDORSEMENT, &template)
            .unwrap();
        let again = tpm
            .create_primary(handle::RH_ENDORSEMENT, &template)
            .unwrap();
        assert_eq!(ak.name, again.name);
        assert_eq!(ak.public.name().unwrap(), ak.name);
        tpm.flush_context(again.handle).unwrap();

        let pcrs = crate::quoted_pcrs(crate::DEFAULT_PCR);
        let before = tpm.pcr_read(&pcrs).unwrap();
        tpm.pcr_extend(crate::DEFAULT_PCR, &[0x42; 32]).unwrap();
        let after = tpm.pcr_read(&pcrs).unwrap();
        let old = before
            .iter()
            .find(|(p, _)| *p == crate::DEFAULT_PCR)
            .unwrap()
            .1;
        let new = after
            .iter()
            .find(|(p, _)| *p == crate::DEFAULT_PCR)
            .unwrap()
            .1;
        assert_eq!(new, crate::replay::extend(&old, &[0x42; 32]));

        let quoted = tpm.quote(ak.handle, &[7; 32], &pcrs).unwrap();
        let attest = TpmsAttest::parse(&quoted.attest).unwrap();
        assert_eq!(attest.extra_data, [7; 32]);
        assert_eq!(attest.pcr_select[0].pcrs, pcrs);
        let digest = crate::replay::pcr_digest(&attest.pcr_select, &after).unwrap();
        assert_eq!(attest.pcr_digest, digest);
        assert_eq!(
            TpmtSignature::parse(&quoted.signature).unwrap().hash(),
            alg::SHA256
        );
        tpm.flush_context(ak.handle).unwrap();
    }

    #[test]
    fn the_ek_and_its_certificate_are_read_when_provisioned() {
        let Some(mut tpm) = swtpm() else { return };
        for index in [handle::EK_CERT_RSA_NV, handle::EK_CERT_ECC_NV] {
            match tpm.nv_read_public(index) {
                Ok(nv) => {
                    let cert = tpm.nv_read(&nv).unwrap();
                    // A DER certificate opens with a SEQUENCE.
                    assert_eq!(cert.first(), Some(&0x30));
                }
                Err(e) => assert!(e.response_code().unwrap().is(crate::marshal::rc::HANDLE)),
            }
        }
        let ek = match tpm.read_public(handle::EK_RSA_PERSISTENT) {
            Ok(ek) => ek,
            Err(_) => tpm
                .create_primary(handle::RH_ENDORSEMENT, &public::ek_rsa_template())
                .unwrap(),
        };
        assert_eq!(ek.public.auth_policy, public::EK_POLICY_A_SHA256);
        assert!(ek.public.rsa_modulus().is_some());
        if ek.handle != handle::EK_RSA_PERSISTENT {
            tpm.flush_context(ek.handle).unwrap();
        }
    }
}
