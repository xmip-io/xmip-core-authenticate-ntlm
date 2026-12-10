#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    warn(
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        reason = "reads the NTLM messages a Party sent: a length or offset that does not fit \
                  is refused, never a panic; the tests index what they wrote themselves"
    )
)]

//! Authenticate by ntlm, both sides: a password Xmip holds, presented as the
//! `NTLMv2` response to a server's challenge, and a presented response,
//! verified against the stored hash.
//!
//! Outward, [`NtlmPresenter`] presents a Party's `password` identity, or a
//! Location's own password, in a security token a protocol wraps, SMB's
//! session setup among them ([`present`]; ADR-0019 clause 3, amendment
//! 2026-12-04; the owner, 2026-12-04: *Each authentication should be in its
//! module aka repo*): the NEGOTIATE, then the AUTHENTICATE answering the
//! server's CHALLENGE, with a MIC where the server says its time, made
//! otherwise at the time the node's Clock reads. The
//! response, the session key and the MIC are computed as this gate computes
//! them again, once, in `xmip-core-library-ntlm`. Until 2026-12-04 the SMB
//! transport wrote the logon itself, with no MIC and no key exchange.
//!
//! Inward, the first gate read the user out of a type 3 message and presented it as
//! the claim, with the whole message riding as the `ntlm.authenticate` proof.
//! This gate recomputes what MS-NLMP 3.3.2 says the client computed: from the
//! NT hash the node holds for the user, `NTOWFv2` is HMAC-MD5 over the
//! uppercased user and the domain as the client spelled it, and the
//! `NTProofStr` is HMAC-MD5 under that over the server challenge and the
//! client's blob. Where the recomputed proof is the one in the message, the
//! client knew the password.
//!
//! The server challenge is the node's own: whoever sent the type 2 message
//! tells this verifier with [`Verifier::issued`], and a challenge proves one
//! response and is then spent, so a captured type 3 replayed later meets no
//! outstanding challenge and is refused. Offline throughout (ADR-0045): the
//! hashes are configuration, and nothing is asked of a domain controller.
//!
//! A response that has proven is then held to two things its own bytes say,
//! as [MS-NLMP] 3.2.5.1.2 has a server do, and the proof covers both. Its
//! timestamp must lie within [`LIFETIME`] of the node's clock, thirty-six
//! hours unless said. And where the node says which service it is
//! ([`Verifier::expecting_target`]), the target name among the response's
//! attribute pairs must be that service, compared as the capability's
//! `ServicePrincipalName`: a client relayed from another server names that
//! server and is refused naming both, and a name the client flags as taken
//! from an untrusted source is no name, as the specification says (ADR-0054).
//! A response whose blob is not an `NTLMv2` client challenge has neither to
//! be held to, and is refused however its proof reads.
//!
//! It is held, too, to the exchange and the channel it belongs to
//! ([`binding`]): where the node says which channel it serves
//! ([`Verifier::bound_to_channel`]) the response must be bound to that one,
//! and where the client says its message carries a MIC and the transport
//! presents the two messages before it, the MIC must verify over all three.
//! [`Verifier::requiring_integrity`] refuses a response whose MIC cannot be
//! checked at all.
//!
//! What is not verified, and refused by name: an `NTLMv1` or LM response.
//! The session key is derived for the MIC and dropped; this gate proves who
//! and signs nothing.
//!
//! The message's user and domain are compared with the claim as the identify
//! capability's `UserPrincipalName` where both form one, so a claim of
//! `jane@partyx` is the account a type 3 for `jane` in `PARTYX` names,
//! and a different account is refused naming both (ADR-0054).

pub mod account;
pub mod binding;
pub mod present;

pub use account::Account;
pub use binding::{Binding, ChannelBindings, Exchange};
pub use present::NtlmPresenter;

use authenticate::clock::Clock;
use authenticate::mechanism;
use authenticate::{AuthenticateError, Authenticator};
use context::Verified;
use context::property;
use identify::Presented;
use identify::evidence::NTLM_AUTHENTICATE;
use identify::{ServicePrincipalName, UserPrincipalName};
use ntlm::response::{self, response_key};
use ntlm::{Authenticate, ClientChallenge};
use std::sync::Mutex;
use xcore::Mechanism;
use xcore::lock::Locked;

/// How many challenges may be outstanding before the oldest is forgotten.
const OUTSTANDING: usize = 1024;

/// How far a response's own timestamp may lie from the node's clock, in
/// seconds. [MS-NLMP] 3.2.5.1.2 has a server fail a response further off than
/// its `MaxLifetime` and leaves the number to the implementation; thirty-six
/// hours is what its product notes give for current Windows.
pub const LIFETIME: u64 = 36 * 60 * 60;

/// The ntlm authenticator: the accounts the node holds, the challenges it
/// has issued and not yet seen answered, and what it holds a proven response
/// to — its age, and the service the client meant to reach.
#[derive(Debug)]
pub struct Verifier {
    accounts: Vec<Account>,
    challenges: Mutex<Vec<[u8; 8]>>,
    target: Option<ServicePrincipalName>,
    lifetime: u64,
    clock: Clock,
    binding: Binding,
}

impl Verifier {
    /// Verifies against these accounts, with no challenge outstanding, any
    /// target, the specification's lifetime and the system clock.
    #[must_use]
    pub fn new(accounts: Vec<Account>) -> Self {
        Self {
            accounts,
            challenges: Mutex::new(Vec::new()),
            target: None,
            lifetime: LIFETIME,
            clock: Clock::system(0),
            binding: Binding::default(),
        }
    }

    /// Hold the client to the channel this node serves on: the response must
    /// be bound to it, and one bound to another or to none is refused.
    #[must_use]
    pub fn bound_to_channel(mut self, channel: ChannelBindings) -> Self {
        self.binding.channel = Some(channel);
        self
    }

    /// Refuse a response whose MIC cannot be checked: the client says it
    /// carries none, or the transport presented no messages to check it over.
    #[must_use]
    pub const fn requiring_integrity(mut self) -> Self {
        self.binding.integrity = true;
        self
    }

    /// Hold the client to this service: the target name its response carries
    /// must be the same service (ADR-0054). A client relayed from another
    /// server names that server, and is refused here. A response that names
    /// no target, or flags its target as taken from an untrusted source —
    /// which [MS-NLMP] 3.2.5.1.2 has a server treat as none — is refused too.
    #[must_use]
    pub fn expecting_target(mut self, service: ServicePrincipalName) -> Self {
        self.target = Some(service);
        self
    }

    /// How far a response's timestamp may lie from the node's clock.
    #[must_use]
    pub const fn with_lifetime(mut self, seconds: u64) -> Self {
        self.lifetime = seconds;
        self
    }

    /// Where the time comes from; the tests pin it.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = self.clock.reading(clock);
        self
    }

    /// What a response that has proven is still held to. The proof covers
    /// every byte read here, so by now these are the client's own words.
    fn held_to(&self, client: &ClientChallenge) -> Result<(), AuthenticateError> {
        let made = i64::try_from(client.made_at()).unwrap_or(i64::MAX);
        let apart = self.clock.now().abs_diff(made);

        if apart > self.lifetime {
            return Err(AuthenticateError::new(format!(
                "the response was made {apart} seconds from the node's clock, \
                 and the node takes none further off than {}",
                self.lifetime
            )));
        }

        let Some(expected) = &self.target else {
            return Ok(());
        };
        let Some(named) = client.supplied_target() else {
            let why = if client.untrusted {
                "names a target it took from an untrusted source"
            } else {
                "names no target"
            };
            return Err(AuthenticateError::new(format!(
                "the node expects the target '{expected}' and the response {why}"
            )));
        };

        match ServicePrincipalName::parse(named) {
            Some(service) if service.is(expected) => Ok(()),
            _ => Err(AuthenticateError::new(format!(
                "the response was made for '{named}' and this node is '{expected}'"
            ))),
        }
    }

    /// Record a server challenge the node sent in a type 2 message. It proves
    /// one response and is then spent.
    pub fn issued(&self, challenge: [u8; 8]) {
        let mut outstanding = self.challenges.locked();
        if outstanding.len() >= OUTSTANDING {
            outstanding.remove(0);
        }
        outstanding.push(challenge);
    }

    /// Spend the outstanding challenge the response proves under, if any.
    fn spend(&self, key: &[u8; 16], proof: &[u8; 16], blob: &[u8]) -> Option<[u8; 8]> {
        let mut outstanding = self.challenges.locked();
        let found = outstanding.iter().position(|challenge| {
            codec::constant_time::equal(&response::proof(key, challenge, blob), proof)
        });
        let spent = found.map(|at| outstanding.remove(at));
        drop(outstanding);
        spent
    }
}

/// Whether the type 3 message names the account the claim does. Where the
/// message's user and domain form a user principal name, a claim that is one
/// and any `principal.user` evidence must be the same account; a claim that
/// is a bare user is the message's user exactly, as it always was.
fn claimed_by(read: &Authenticate, presented: &Presented) -> Result<(), AuthenticateError> {
    let message = UserPrincipalName::of(&read.user, &read.domain);
    let evidence = authenticate::account::evidenced(presented);
    let value = UserPrincipalName::parse(&presented.value);
    let Some(message) = message else {
        return exactly(read, presented);
    };
    if value.is_none() {
        exactly(read, presented)?;
    }
    match value
        .iter()
        .chain(&evidence)
        .find(|name| !name.is(&message))
    {
        Some(other) => Err(AuthenticateError::new(format!(
            "the type 3 message names '{message}' and the claim names '{other}': another account"
        ))),
        None => Ok(()),
    }
}

/// The comparison where no domain is present: the user, as written.
fn exactly(read: &Authenticate, presented: &Presented) -> Result<(), AuthenticateError> {
    if read.user == presented.value {
        return Ok(());
    }
    Err(AuthenticateError::new(
        "the type 3 message's user is not the claimed value",
    ))
}

impl Authenticator for Verifier {
    fn mechanism(&self) -> Mechanism {
        mechanism::ntlm()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        let encoded = presented.proof(NTLM_AUTHENTICATE).ok_or_else(|| {
            AuthenticateError::new(format!("no {NTLM_AUTHENTICATE} proof was presented"))
        })?;
        let bytes = codec::base64::decode(encoded.trim()).map_err(|cause| {
            AuthenticateError::new(format!("the NTLM message is not base64: {cause}"))
        })?;
        let read = Authenticate::parse(&bytes)?;
        let (proof, blob) = read.ntlmv2()?;

        claimed_by(&read, presented)?;
        let account = self
            .accounts
            .iter()
            .find(|account| account.is(&read.user, &read.domain))
            .ok_or_else(|| {
                AuthenticateError::new(format!(
                    "the node holds no NT hash for '{}' in domain '{}'",
                    read.user, read.domain
                ))
            })?;
        if self.challenges.locked().is_empty() {
            return Err(AuthenticateError::new(
                "the node has no server challenge outstanding: none issued, or already spent",
            ));
        }

        let key = response_key(&account.hash, &read.user, &read.domain);
        let Some(server_challenge) = self.spend(&key, proof, blob) else {
            return Err(AuthenticateError::new(
                "the NTLMv2 response does not prove under the stored hash \
                 and any outstanding challenge",
            ));
        };
        let Some(client) = ClientChallenge::read(blob)? else {
            return Err(AuthenticateError::new(
                "the NT response's blob is not an NTLMv2 client challenge, so neither its \
                 time nor its target can be held to anything",
            ));
        };

        self.held_to(&client)?;
        let negotiate = decoded(presented, property::NTLM_NEGOTIATE)?;
        let challenge = decoded(presented, property::NTLM_CHALLENGE)?;
        self.binding.check(
            &client,
            &Exchange {
                negotiate: negotiate.as_deref(),
                challenge: challenge.as_deref(),
                authenticate: &bytes,
                read: &read,
                response_key: &key,
                server_challenge,
            },
        )?;

        Ok(Verified::Proven)
    }
}

/// A message the transport presented as a proof, where it did.
fn decoded(presented: &Presented, name: &str) -> Result<Option<Vec<u8>>, AuthenticateError> {
    presented
        .proof(name)
        .map(|encoded| {
            codec::base64::decode(encoded.trim()).map_err(|cause| {
                AuthenticateError::new(format!("the {name} proof is not base64: {cause}"))
            })
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::tests::{encrypted, sealed};
    use identify::evidence;
    use ntlm::flags::{NEGOTIATE_KEY_EXCH, NEGOTIATE_UNICODE};
    use ntlm::response::{nt_hash, nt_response, session_base_key};
    use ntlm::{Challenge, Negotiate};
    use std::assert_matches;

    const CHALLENGE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const NOW: i64 = 1_800_000_000;

    /// What a client does with a password and the server's challenge.
    fn minted(user: &str, domain: &str, password: &str, challenge: [u8; 8]) -> String {
        minted_over(
            user,
            domain,
            password,
            challenge,
            &blob(1_800_000_000, None, false, false),
        )
    }

    /// The same, over a blob of the test's choosing: its time, its target.
    fn minted_over(
        user: &str,
        domain: &str,
        password: &str,
        challenge: [u8; 8],
        blob: &[u8],
    ) -> String {
        let key = response_key(&nt_hash(password), user, domain);
        let response = nt_response(&key, &challenge, blob);
        codec::base64::encode(&type_3(user, domain, &response, 0, &[]))
    }

    /// A client's blob made at `unix_seconds`, naming `target` where given,
    /// flagged untrusted where said; `integrity` says a MIC was written.
    fn blob(unix_seconds: u64, target: Option<&str>, untrusted: bool, integrity: bool) -> Vec<u8> {
        ClientChallenge {
            target: target.map(str::to_string),
            untrusted,
            integrity,
            ..ClientChallenge::at(unix_seconds)
        }
        .to_blob([0x22; 8])
    }

    /// A Unicode type 3 from `WORKSTATION` with this NT response.
    fn type_3(
        user: &str,
        domain: &str,
        response: &[u8],
        flags: u32,
        session_key: &[u8],
    ) -> Vec<u8> {
        Authenticate {
            user: user.to_string(),
            domain: domain.to_string(),
            workstation: "WORKSTATION".to_string(),
            flags: NEGOTIATE_UNICODE | flags,
            lm_response: vec![0; 24],
            nt_response: response.to_vec(),
            session_key: session_key.to_vec(),
        }
        .to_bytes()
    }

    fn verifier() -> Verifier {
        let account = Account::from_hex("Alice", &codec::hex::encode(&nt_hash("correct horse")))
            .expect("the hash should be hexadecimal");
        let verifier = Verifier::new(vec![account.in_domain("corp")]).with_clock(|| NOW);
        verifier.issued(CHALLENGE);
        verifier
    }

    #[test]
    fn a_proven_response_is_held_to_the_service_the_node_is() {
        // MS-NLMP 3.2.5.1.2 and ADR-0054: the target name is the client's own
        // word for which server it meant, and the proof covers it.
        let here = ServicePrincipalName::parse("HTTP/xmip.example")
            .expect("the service principal name should parse");
        let made = |target: Option<&str>, untrusted: bool| {
            let blob = blob(NOW.unsigned_abs(), target, untrusted, true);
            minted_over("alice", "CORP", "correct horse", CHALLENGE, &blob)
        };

        let ours = made(Some("HTTP/XMIP.Example"), false);
        let verified = verifier()
            .expecting_target(here.clone())
            .verify(&presented("alice", &ours))
            .expect("the same service, spelled another way, should be taken");
        assert_eq!(verified, Verified::Proven);

        let relayed = made(Some("HTTP/other.example"), false);
        let failure = verifier()
            .expecting_target(here.clone())
            .verify(&presented("alice", &relayed))
            .expect_err("a response made for another server should be refused");
        assert!(failure.message.contains("HTTP/other.example"), "{failure}");
        assert!(failure.message.contains("HTTP/xmip.example"), "{failure}");

        let untrusted = made(Some("HTTP/xmip.example"), true);
        let failure = verifier()
            .expecting_target(here.clone())
            .verify(&presented("alice", &untrusted))
            .expect_err("an untrusted target should be refused");
        assert!(failure.message.contains("untrusted source"), "{failure}");

        let silent = made(None, false);
        let failure = verifier()
            .expecting_target(here)
            .verify(&presented("alice", &silent))
            .expect_err("a response naming no target should be refused");
        assert!(failure.message.contains("names no target"), "{failure}");
        assert_matches!(
            verifier().verify(&presented("alice", &silent)),
            Ok(Verified::Proven)
        );
    }

    #[test]
    fn a_proven_response_made_too_long_ago_is_refused_saying_how_long() {
        let old = blob((NOW - 37 * 60 * 60).unsigned_abs(), None, false, false);
        let stale = minted_over("alice", "CORP", "correct horse", CHALLENGE, &old);

        let failure = verifier()
            .verify(&presented("alice", &stale))
            .expect_err("a stale response should be refused");
        assert!(failure.message.contains("133200 seconds"), "{failure}");

        let kept = verifier().with_lifetime(48 * 60 * 60);
        assert_matches!(
            kept.verify(&presented("alice", &stale)),
            Ok(Verified::Proven)
        );
    }

    fn presented(user: &str, message: &str) -> Presented {
        Presented::passed(mechanism::ntlm(), user).with_proof(NTLM_AUTHENTICATE, message)
    }

    /// The channel a node serves on behind a certificate of this hash.
    fn served(certificate_hash: &[u8]) -> ChannelBindings {
        ChannelBindings::tls_server_end_point(certificate_hash)
            .expect("a certificate's hash should fit the structure")
    }

    /// The three messages of one exchange, as a Windows client makes them:
    /// key exchange negotiated, a MIC over all three, bound to `channel`.
    struct Spoken {
        negotiate: Vec<u8>,
        challenge: Vec<u8>,
        authenticate: Vec<u8>,
    }

    impl Spoken {
        fn over(channel: Option<[u8; 16]>) -> Self {
            let negotiate = Negotiate::new(0xE208_8297).to_bytes();
            let challenge = Challenge::new(0xE28A_8215, CHALLENGE).to_bytes();

            let blob = ClientChallenge {
                integrity: true,
                channel,
                ..ClientChallenge::at(NOW.unsigned_abs())
            }
            .to_blob([0x22; 8]);
            let key = response_key(&nt_hash("correct horse"), "alice", "CORP");
            let proof = response::proof(&key, &CHALLENGE, &blob);
            let response = nt_response(&key, &CHALLENGE, &blob);

            let base = session_base_key(&key, &proof);
            let random = [0x55u8; 16];
            let mut authenticate = type_3(
                "alice",
                "CORP",
                &response,
                NEGOTIATE_KEY_EXCH,
                &encrypted(&base, &random),
            );
            sealed(&random, &negotiate, &challenge, &mut authenticate);

            Self {
                negotiate,
                challenge,
                authenticate,
            }
        }

        fn presented(&self) -> Presented {
            presented("alice", &codec::base64::encode(&self.authenticate))
                .with_proof(
                    property::NTLM_NEGOTIATE,
                    codec::base64::encode(&self.negotiate),
                )
                .with_proof(
                    property::NTLM_CHALLENGE,
                    codec::base64::encode(&self.challenge),
                )
        }
    }

    #[test]
    fn an_exchange_whose_mic_and_channel_hold_is_proven_and_a_changed_message_is_not() {
        let channel = served(&[0xAB; 32]);
        let strict = || {
            verifier()
                .bound_to_channel(served(&[0xAB; 32]))
                .requiring_integrity()
        };

        let spoken = Spoken::over(Some(channel.hash()));
        let verified = strict()
            .verify(&spoken.presented())
            .expect("the MIC and the channel should hold");
        assert_eq!(verified, Verified::Proven);

        // Someone in the middle cleared a flag in the first message.
        let mut downgraded = Spoken::over(Some(channel.hash()));
        downgraded.negotiate[12] ^= 0x10;
        let failure = strict()
            .verify(&downgraded.presented())
            .expect_err("a changed NEGOTIATE should be refused");
        assert!(failure.message.contains("MIC does not verify"), "{failure}");

        let mut another = Spoken::over(Some(channel.hash()));
        another.challenge[24] ^= 0xFF;
        let failure = strict()
            .verify(&another.presented())
            .expect_err("another CHALLENGE should be refused");
        assert!(failure.message.contains("not the one"), "{failure}");
    }

    #[test]
    fn a_response_bound_to_another_channel_or_to_none_is_refused_where_the_node_is_bound() {
        let bound = || verifier().bound_to_channel(served(&[1; 32]));
        let elsewhere = served(&[2; 32]);

        let relayed = Spoken::over(Some(elsewhere.hash()));
        let failure = bound()
            .verify(&relayed.presented())
            .expect_err("a response bound to another channel should be refused");
        assert!(failure.message.contains("another channel"), "{failure}");

        let unbound = Spoken::over(None);
        let failure = bound()
            .verify(&unbound.presented())
            .expect_err("an unbound response should be refused");
        assert!(failure.message.contains("bound to none"), "{failure}");
        assert_matches!(
            verifier().verify(&unbound.presented()),
            Ok(Verified::Proven)
        );
    }

    #[test]
    fn a_mic_that_cannot_be_checked_is_refused_only_where_the_node_requires_one() {
        let spoken = Spoken::over(None);
        let alone = presented("alice", &codec::base64::encode(&spoken.authenticate));

        assert_matches!(verifier().verify(&alone), Ok(Verified::Proven));
        let failure = verifier()
            .requiring_integrity()
            .verify(&alone)
            .expect_err("a MIC that cannot be checked should be refused");
        assert!(failure.message.contains("ntlm.negotiate"), "{failure}");

        let silent = minted("alice", "CORP", "correct horse", CHALLENGE);
        let failure = verifier()
            .requiring_integrity()
            .verify(&presented("alice", &silent))
            .expect_err("a response without a MIC should be refused");
        assert!(failure.message.contains("carries none"), "{failure}");
    }

    #[test]
    fn a_response_made_with_the_right_password_is_proven_and_spends_the_challenge() {
        let gate = verifier();
        let message = minted("alice", "CORP", "correct horse", CHALLENGE);

        let verified = gate
            .verify(&presented("alice", &message))
            .expect("the response should be proven");
        let replayed = gate
            .verify(&presented("alice", &message))
            .expect_err("a spent challenge should be refused");

        assert_eq!(verified, Verified::Proven);
        assert!(replayed.message.contains("no server challenge outstanding"));
    }

    #[test]
    fn a_proven_response_over_a_blob_that_is_no_client_challenge_is_refused() {
        // The proof holds under the stored hash, and the blob it covers is
        // not an NTLMv2 client challenge: nothing in it can be held to the
        // node's clock or its service, so it is refused and never proven.
        let blob = [0x09_u8; 40];
        let message = minted_over("alice", "CORP", "correct horse", CHALLENGE, &blob);

        let refused = verifier()
            .verify(&presented("alice", &message))
            .expect_err("the response should be refused");

        assert!(refused.message.contains("client challenge"), "{refused}");
    }

    #[test]
    fn a_response_made_with_another_password_is_refused_and_the_challenge_stays() {
        let verifier = verifier();
        let wrong = minted("alice", "CORP", "wrong horse", CHALLENGE);
        let right = minted("alice", "CORP", "correct horse", CHALLENGE);

        let failure = verifier
            .verify(&presented("alice", &wrong))
            .expect_err("the response should be refused");

        assert!(failure.message.contains("does not prove"));
        assert_matches!(
            verifier.verify(&presented("alice", &right)),
            Ok(Verified::Proven)
        );
    }

    #[test]
    fn a_response_to_a_challenge_the_node_never_issued_is_refused() {
        let message = minted("alice", "CORP", "correct horse", [9; 8]);

        let failure = verifier()
            .verify(&presented("alice", &message))
            .expect_err("the response should be refused");

        assert!(failure.message.contains("does not prove"));
    }

    #[test]
    fn a_user_the_node_holds_no_hash_for_is_refused_by_name() {
        let message = minted("mallory", "CORP", "correct horse", CHALLENGE);

        let failure = verifier()
            .verify(&presented("mallory", &message))
            .expect_err("the response should be refused");

        assert!(failure.message.contains("no NT hash for 'mallory'"));
    }

    #[test]
    fn a_claim_that_is_not_the_messages_user_is_refused() {
        let message = minted("alice", "CORP", "correct horse", CHALLENGE);

        let failure = verifier()
            .verify(&presented("bob", &message))
            .expect_err("the response should be refused");

        assert!(failure.message.contains("not the claimed value"));
    }

    #[test]
    fn a_claim_by_user_principal_name_is_the_account_the_message_names_by_user_and_domain() {
        for claim in ["alice@corp", "CORP\\Alice"] {
            let gate = verifier();
            let message = minted("alice", "CORP", "correct horse", CHALLENGE);
            let verified = gate
                .verify(&presented(claim, &message))
                .expect("the response should be proven");
            assert_eq!(verified, Verified::Proven, "{claim}");
        }
        // The first gate's claim: the user as the value, the name as evidence.
        let message = minted("alice", "CORP", "correct horse", CHALLENGE);
        let filed =
            presented("alice", &message).with_evidence(evidence::PRINCIPAL_USER, "alice@corp");
        assert_eq!(
            verifier()
                .verify(&filed)
                .expect("the response should be proven"),
            Verified::Proven
        );
    }

    #[test]
    fn a_claim_of_another_account_than_the_message_names_is_refused_naming_both() {
        let message = minted("alice", "CORP", "correct horse", CHALLENGE);
        let elsewhere = presented("alice@other", &message);
        let filed =
            presented("alice", &message).with_evidence(evidence::PRINCIPAL_USER, "bob@corp");

        for (claim, other) in [(elsewhere, "'alice@other'"), (filed, "'bob@corp'")] {
            let failure = verifier()
                .verify(&claim)
                .expect_err("the response should be refused");
            assert!(
                failure.message.contains("'alice@corp'") && failure.message.contains(other),
                "{}",
                failure.message
            );
        }
    }

    #[test]
    fn a_missing_proof_is_refused_by_name() {
        let bare = Presented::passed(mechanism::ntlm(), "alice");

        let missing = verifier()
            .verify(&bare)
            .expect_err("the response should be refused");

        assert!(missing.message.contains("ntlm.authenticate"));
    }

    #[test]
    fn an_nt_hash_that_is_not_hexadecimal_is_refused() {
        let failure = Account::from_hex("alice", "not-a-hash")
            .expect_err("an NT hash that is not hexadecimal should be refused");

        assert!(failure.message.contains("thirty-two"));
    }
}
