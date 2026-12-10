//! The outward side: a password Xmip holds proved to the far side by
//! `NTLMv2` (ADR-0019 clause 3, amendment 2026-12-04), in this module, which
//! verifies a response inward. What it presents is a `password` identity
//! ([`Presenter::presents`]), as a MySQL login plugin does: a user and a
//! password are what NTLM proves, and NTLM is only how. The protocol frames
//! the messages: SMB's session setup carries them in its security buffer.
//!
//! The exchange takes two steps ([MS-NLMP] 3.1.5.1): the NEGOTIATE, asking
//! for [`ASKED`]; then the AUTHENTICATE answering the server's CHALLENGE,
//! after which nothing more goes ([`Step::Done`]). The AUTHENTICATE carries
//! the `NTLMv2` response (3.3.2), computed as the gate computes it again,
//! once, in `xmip-core-library-ntlm` (`ntlm::response`): the response key
//! from the password, the user and the domain the identity's value names —
//! `PARTYX\orders`, or a user alone, a user principal name among them, in
//! no domain — and the client's blob over the server's target information,
//! made at the server's time where it says one and otherwise at the time
//! the node's Clock reads, handed in as the presenter is built (ADR-0068,
//! amendment 2026-11-15).
//!
//! Where the server says its time, the client writes a MIC over the three
//! messages, says so in its blob's `MsvAvFlags`, and sends `Z(24)` as its LM
//! response (3.1.5.1.2); where it says none, the client writes no MIC and
//! sends the `LMv2` response. Where the server agrees to key exchange, the
//! session key is drawn fresh and sent sealed under the session base key
//! (3.4.5.1); the MIC is made under it, and it is then dropped: what would
//! sign or seal a protocol's messages with it is not built. The response
//! names no workstation, no target service and no channel: the channel a
//! presenter is told says only whether TLS protects it (open problem 292).

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{
    Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step, unpresented,
};
use ntlm::flags::{
    NEGOTIATE_128, NEGOTIATE_EXTENDED_SESSIONSECURITY, NEGOTIATE_KEY_EXCH, NEGOTIATE_NTLM,
    NEGOTIATE_UNICODE, REQUEST_TARGET,
};
use ntlm::response::{
    lm_response, mic, nt_hash, nt_response, proof, response_key, session_base_key,
};
use ntlm::{Authenticate, Challenge, ClientChallenge, MIC_LENGTH, MIC_OFFSET, Negotiate};
use std::fmt;
use std::sync::Arc;
use xcore::{Clock, Mechanism, SecretKind};

use crate::binding::rc4;

/// A security token, the frame naming it `NTLM`: the three messages a
/// protocol wraps.
pub const TOKEN: Form = Form::new(Frame::Token, "NTLM");

/// What the NEGOTIATE asks a server to agree to: names in UTF-16, the
/// server's name and target information, NTLM, extended session security,
/// a 128-bit session key, exchanged.
pub const ASKED: u32 = NEGOTIATE_UNICODE
    | REQUEST_TARGET
    | NEGOTIATE_NTLM
    | NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NEGOTIATE_128
    | NEGOTIATE_KEY_EXCH;

/// The fresh bytes an AUTHENTICATE draws: the system's, but where a test
/// pins them to MS-NLMP 4.2.4's.
#[derive(Clone, Copy)]
struct Drawn {
    /// The client's challenge.
    nonce: fn() -> [u8; 8],
    /// The session key, where key exchange is agreed.
    key: fn() -> [u8; 16],
}

/// A Party's `password` identity, or a Location's own password, in a
/// security token, its value the user — `DOMAIN\user` — and its secret the
/// password, proved by `NTLMv2`.
#[derive(Clone)]
pub struct NtlmPresenter {
    /// What a logon is made at where the server says no time: the node's.
    clock: Arc<dyn Clock>,
    drawn: Drawn,
}

/// The clock is a trait object that need not print, and what it draws is
/// only where it draws from: neither is shown.
impl fmt::Debug for NtlmPresenter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtlmPresenter").finish_non_exhaustive()
    }
}

impl NtlmPresenter {
    /// Made at the times `clock` reads, the node's Clock, its bytes drawn
    /// from the system's source.
    #[must_use]
    pub fn timed_by(clock: Arc<dyn Clock>) -> Self {
        Self::drawing(clock, codec::random::array, codec::random::array)
    }

    /// Made at the times `clock` reads, its client challenge `nonce` and
    /// its session key `key`: a test's, pinning them.
    pub(crate) fn drawing(
        clock: Arc<dyn Clock>,
        nonce: fn() -> [u8; 8],
        key: fn() -> [u8; 16],
    ) -> Self {
        Self {
            clock,
            drawn: Drawn { nonce, key },
        }
    }
}

impl Presenter for NtlmPresenter {
    fn mechanism(&self) -> Mechanism {
        mechanism::ntlm()
    }

    /// A `password` identity: a user and a password, which NTLM proves.
    fn presents(&self) -> Mechanism {
        mechanism::password()
    }

    fn forms(&self) -> &'static [Form] {
        &[TOKEN]
    }

    /// On any channel: `NTLMv2` never says the password, only what it makes
    /// over the server's challenge.
    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != TOKEN {
            return Err(unpresented(&self.mechanism(), form));
        }
        let password = identity.held(SecretKind::Password, "ntlm")?;
        let (domain, user) = identity
            .value
            .split_once('\\')
            .unwrap_or(("", identity.value));
        if user.is_empty() {
            return Err(AuthenticateError::new(format!(
                "NTLM proves a password for a user, and the secret '{}' is presented for none",
                identity.secret.name()
            )));
        }
        Ok(Box::new(LoggingOn {
            key: response_key(&nt_hash(password), user, domain),
            user: user.to_string(),
            domain: domain.to_string(),
            clock: Arc::clone(&self.clock),
            drawn: self.drawn,
            next: Next::Negotiate,
        }))
    }
}

/// Where an exchange stands.
enum Next {
    /// The NEGOTIATE goes.
    Negotiate,
    /// The CHALLENGE is answered, the NEGOTIATE that went kept for the MIC.
    Authenticate(Vec<u8>),
    /// Nothing more goes.
    Done,
}

/// One `NTLMv2` logon, a step at a time: the response key, never the
/// password, held between them.
struct LoggingOn {
    key: [u8; 16],
    user: String,
    domain: String,
    clock: Arc<dyn Clock>,
    drawn: Drawn,
    next: Next,
}

impl Exchange for LoggingOn {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        match core::mem::replace(&mut self.next, Next::Done) {
            Next::Negotiate => {
                let negotiate = Negotiate::new(ASKED).to_bytes();
                self.next = Next::Authenticate(negotiate.clone());
                Ok(Step::Send(Said::new(negotiate)))
            }
            Next::Authenticate(negotiate) => {
                Ok(Step::Send(Said::new(self.answer(&negotiate, challenge)?)))
            }
            Next::Done => Ok(Step::Done),
        }
    }
}

impl LoggingOn {
    /// Now, as the node's Clock reads it, a `FILETIME`: none before 1601.
    fn now(&self) -> u64 {
        let ticks = codec::filetime::from_unix_nanos(self.clock.unix_timestamp_nanos());
        u64::try_from(ticks.max(0)).unwrap_or(u64::MAX)
    }

    /// The AUTHENTICATE answering `challenge`, the CHALLENGE as it came,
    /// after `negotiate`, the NEGOTIATE as it went.
    fn answer(&self, negotiate: &[u8], challenge: &[u8]) -> Result<Vec<u8>, AuthenticateError> {
        let offered = Challenge::parse(challenge)?;
        let flags = ASKED & offered.flags;
        let server_time = ClientChallenge::server_time(&offered.target_info)?;
        let made = ClientChallenge {
            timestamp: server_time.unwrap_or_else(|| self.now()),
            integrity: server_time.is_some(),
            ..ClientChallenge::default()
        };
        let nonce = (self.drawn.nonce)();
        let blob = made.to_blob_over(nonce, &offered.target_info)?;
        let proven = proof(&self.key, &offered.server_challenge, &blob);
        let base = session_base_key(&self.key, &proven);
        let (exported, sealed) = if flags & NEGOTIATE_KEY_EXCH == 0 {
            (base, Vec::new())
        } else {
            let drawn = (self.drawn.key)();
            (drawn, rc4(&base, &drawn))
        };
        let lm = if made.integrity {
            vec![0; 24]
        } else {
            lm_response(&self.key, &offered.server_challenge, &nonce)
        };

        let mut authenticate = Authenticate {
            user: self.user.clone(),
            domain: self.domain.clone(),
            workstation: String::new(),
            flags,
            lm_response: lm,
            nt_response: nt_response(&self.key, &offered.server_challenge, &blob),
            session_key: sealed,
        }
        .to_bytes();
        if made.integrity {
            let short =
                || AuthenticateError::new("the AUTHENTICATE message is too short to carry a MIC");
            let sealed = mic(&exported, negotiate, challenge, &authenticate).ok_or_else(short)?;
            authenticate
                .get_mut(MIC_OFFSET..MIC_OFFSET + MIC_LENGTH)
                .ok_or_else(short)?
                .copy_from_slice(&sealed);
        }
        Ok(authenticate)
    }
}

#[cfg(test)]
mod tests;
