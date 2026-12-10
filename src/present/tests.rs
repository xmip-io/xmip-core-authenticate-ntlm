//! The presenter against MS-NLMP 4.2.4's worked example, and against this
//! module's own gate, inward.

use super::*;
use crate::{Account, Verifier};
use authenticate::Authenticator as _;
use authenticate::present::Presenters;
use context::{Verified, property};
use identify::Presented;
use identify::evidence::NTLM_AUTHENTICATE;
use std::assert_matches;
use xcore::{Secret, SecretName};

/// MS-NLMP 4.2.4's server challenge.
const SERVER: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

/// MS-NLMP 4.2.4.2's CHALLENGE flags: key exchange among them.
const OFFERED: u32 = 0xE28A_8233;

/// The second the gate's and the presenter's clocks read, and the server
/// says its time is.
const SECONDS: i64 = 1_800_000_000;

fn password(value: &str) -> Secret {
    let name = SecretName::new("party-x.smb").expect("the secret's name should be valid");
    Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
        .expect("the secret should be made")
}

fn hex(bytes: &[u8]) -> String {
    codec::hex::encode(bytes)
}

/// What a step sends.
fn sent(step: Step) -> Vec<u8> {
    match step {
        Step::Send(said) => said.bytes().to_vec(),
        Step::Done => panic!("the step should send something"),
    }
}

/// MS-NLMP 4.2.4.1.3's server pairs, `MsvAvNbDomainName` "Domain" and
/// `MsvAvNbComputerName` "Server", after the server's time where it says
/// one, and the end of the list.
fn target_info(time: Option<u64>) -> Vec<u8> {
    let mut pairs = Vec::new();
    if let Some(ticks) = time {
        pairs.extend([0x07, 0x00, 0x08, 0x00]);
        pairs.extend(ticks.to_le_bytes());
    }
    for (id, name) in [(0x02_u8, "Domain"), (0x01, "Server")] {
        let name = codec::utf16::encode(name);
        pairs.extend([
            id,
            0x00,
            u8::try_from(name.len()).expect("a NetBIOS name should be shorter than 256 bytes"),
            0x00,
        ]);
        pairs.extend(name);
    }
    pairs.extend([0, 0, 0, 0]);
    pairs
}

/// A CHALLENGE agreeing to `flags` under MS-NLMP 4.2.4's server challenge,
/// its target information saying the server's time where `time` is one.
fn challenge(flags: u32, time: Option<u64>) -> Vec<u8> {
    Challenge {
        flags,
        server_challenge: SERVER,
        target_name: "Server".to_string(),
        target_info: target_info(time),
    }
    .to_bytes()
}

/// The server's time: the gate's clock, as a `FILETIME`.
fn server_time() -> u64 {
    ClientChallenge::at(SECONDS.unsigned_abs()).timestamp
}

/// The NEGOTIATE and the AUTHENTICATE of one logon by `presenter` as
/// `value` with `secret`, answering `challenge`; nothing goes after them.
fn logged_on(
    presenter: &NtlmPresenter,
    value: &str,
    secret: &Secret,
    challenge: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut logon = presenter
        .present(Identity::new(value, secret), TOKEN, &Channel::clear())
        .expect("the password should be presented");
    let negotiate = sent(logon.step(&[]).expect("the NEGOTIATE should go"));
    let authenticate = sent(
        logon
            .step(challenge)
            .expect("the CHALLENGE should be answered"),
    );
    assert_matches!(
        logon.step(b"after").expect("the exchange should be done"),
        Step::Done
    );
    (negotiate, authenticate)
}

/// A clock reading one moment, in nanoseconds since 1970. Not the estate's
/// `xcore::clock::Stepped`, which holds an `i64` of them, some 292 years
/// either side: MS-NLMP 4.2.4's time zero is 1601.
struct Fixed(i128);

impl Clock for Fixed {
    fn unix_timestamp_nanos(&self) -> i128 {
        self.0
    }
}

/// A presenter as a node builds it, its clock at [`SECONDS`].
fn presenter() -> NtlmPresenter {
    NtlmPresenter::timed_by(Arc::new(Fixed(i128::from(SECONDS) * 1_000_000_000)))
}

/// MS-NLMP 4.2.4's drawing: its clock at time zero, the client challenge
/// 0xaa eight times, the session key 0x55 sixteen times.
fn worked() -> NtlmPresenter {
    let zero = Arc::new(Fixed(codec::filetime::to_unix_nanos(0)));
    NtlmPresenter::drawing(zero, || [0xaa; 8], || [0x55; 16])
}

/// This module's gate, holding `User` in `Domain` with the password
/// `Password`, its clock at [`SECONDS`], the challenge issued, a MIC
/// required.
fn gate() -> Verifier {
    let hash = codec::hex::encode(&nt_hash("Password"));
    let account = Account::from_hex("User", &hash)
        .expect("the hash should be hexadecimal")
        .in_domain("Domain");
    let gate = Verifier::new(vec![account])
        .with_clock(|| SECONDS)
        .requiring_integrity();
    gate.issued(SERVER);
    gate
}

/// The claim the gate is handed: the AUTHENTICATE, and the NEGOTIATE and
/// CHALLENGE before it, as a transport presents them.
fn presented(negotiate: &[u8], challenge: &[u8], authenticate: &[u8]) -> Presented {
    Presented::passed(mechanism::ntlm(), "Domain\\User")
        .with_proof(NTLM_AUTHENTICATE, codec::base64::encode(authenticate))
        .with_proof(property::NTLM_NEGOTIATE, codec::base64::encode(negotiate))
        .with_proof(property::NTLM_CHALLENGE, codec::base64::encode(challenge))
}

#[test]
fn a_logon_is_ms_nlmp_4_2_4s_worked_example() {
    let offered = challenge(OFFERED, None);
    let (negotiate, authenticate) =
        logged_on(&worked(), "Domain\\User", &password("Password"), &offered);

    assert_eq!(
        Negotiate::parse(&negotiate)
            .expect("the message should read back")
            .flags,
        ASKED
    );
    let read = Authenticate::parse(&authenticate).expect("the message should read back");
    assert_eq!(
        (
            read.user.as_str(),
            read.domain.as_str(),
            read.workstation.as_str()
        ),
        ("User", "Domain", "")
    );
    // 4.2.4.2.1, 4.2.4.2.2 and 4.2.4.2.3: the LMv2 response, the
    // NTProofStr over temp, and the session key sealed under the base key.
    assert_eq!(
        hex(&read.lm_response),
        "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
    );
    let (proven, blob) = read.ntlmv2().expect("the response should be NTLMv2");
    assert_eq!(hex(proven), "68cd0ab851e51c96aabc927bebef6a1c");
    let mut temp = vec![1, 1, 0, 0, 0, 0, 0, 0];
    temp.extend([0; 8]);
    temp.extend([0xaa; 8]);
    temp.extend([0; 4]);
    temp.extend(target_info(None));
    temp.extend([0; 4]);
    assert_eq!(blob, temp.as_slice());
    assert_eq!(hex(&read.session_key), "c5dad2544fc9799094ce1ce90bc9d03e");
    assert_eq!(read.flags, ASKED & OFFERED);
    assert_eq!(
        Authenticate::mic(&authenticate),
        Some(&[0; 16]),
        "a server saying no time is written no MIC"
    );
}

#[test]
fn a_logon_at_the_servers_time_carries_a_mic_the_gate_verifies_and_a_change_breaks_it() {
    for (presenter, flags) in [
        (presenter(), OFFERED),
        (worked(), OFFERED),
        (presenter(), OFFERED & !NEGOTIATE_KEY_EXCH),
    ] {
        let offered = challenge(flags, Some(server_time()));
        let (negotiate, authenticate) =
            logged_on(&presenter, "Domain\\User", &password("Password"), &offered);
        let read = Authenticate::parse(&authenticate).expect("the message should read back");
        assert_eq!(
            read.lm_response, [0; 24],
            "Z(24) where the server says its time"
        );
        assert_eq!(read.session_key.is_empty(), flags & NEGOTIATE_KEY_EXCH == 0);

        let verified = gate()
            .verify(&presented(&negotiate, &offered, &authenticate))
            .expect("the logon should be proven with its MIC verified");
        assert_eq!(verified, Verified::Proven);

        let mut changed = negotiate;
        changed[12] ^= 0x01;
        let failure = gate()
            .verify(&presented(&changed, &offered, &authenticate))
            .expect_err("a NEGOTIATE changed on its way should be refused");
        assert!(failure.message.contains("MIC does not verify"), "{failure}");
    }
}

#[test]
fn a_logon_with_another_password_does_not_prove_and_says_no_password() {
    let offered = challenge(OFFERED, Some(server_time()));
    let (negotiate, authenticate) = logged_on(
        &presenter(),
        "Domain\\User",
        &password("correct-horse"),
        &offered,
    );

    let failure = gate()
        .verify(&presented(&negotiate, &offered, &authenticate))
        .expect_err("another password should be refused");
    assert!(failure.message.contains("does not prove"), "{failure}");
    let said = codec::utf16::encode("correct-horse");
    for message in [&negotiate, &authenticate] {
        assert!(!message.windows(said.len()).any(|bytes| bytes == said));
    }
}

#[test]
fn where_the_server_says_no_time_a_logon_is_made_at_the_nodes_clock() {
    let offered = challenge(OFFERED, None);
    let (_, authenticate) = logged_on(
        &presenter(),
        "Domain\\User",
        &password("Password"),
        &offered,
    );

    let read = Authenticate::parse(&authenticate).expect("the message should read back");
    let (_, blob) = read.ntlmv2().expect("the response should be NTLMv2");
    assert_eq!(blob[8..16], server_time().to_le_bytes());
}

#[test]
fn a_user_alone_or_a_user_principal_name_logs_on_in_no_domain() {
    for value in ["orders", "orders@party-x.example"] {
        let offered = challenge(OFFERED, None);
        let (_, authenticate) = logged_on(&worked(), value, &password("Password"), &offered);
        let read = Authenticate::parse(&authenticate).expect("the message should read back");
        assert_eq!((read.user.as_str(), read.domain.as_str()), (value, ""));
    }
}

#[test]
fn another_form_a_key_no_user_and_no_challenge_are_refused_never_saying_the_secret() {
    let presenter = presenter();
    let secret = password("correct-horse");
    let present = |value: &str, secret: &Secret, form: Form| {
        presenter
            .present(Identity::new(value, secret), form, &Channel::clear())
            .err()
            .expect("the presentation should be refused")
    };

    let other_form = present("Domain\\User", &secret, Form::new(Frame::Login, ""));
    assert!(
        other_form
            .message
            .contains("ntlm is not presented in a login"),
        "{other_form}"
    );

    let pem = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let name = SecretName::new("party-x.key").expect("the secret's name should be valid");
    let key =
        Secret::new(name, SecretKind::Key, pem.to_vec()).expect("the key secret should be made");
    let keyed = present("Domain\\User", &key, TOKEN);
    assert!(keyed.message.contains("'party-x.key' is a key"), "{keyed}");

    for nobody in ["", "Domain\\"] {
        let refused = present(nobody, &secret, TOKEN);
        assert!(refused.message.contains("'party-x.smb'"), "{refused}");
        assert!(refused.message.contains("presented for none"), "{refused}");
        assert!(
            !refused.message.contains("correct-horse"),
            "never the secret"
        );
    }

    let mut presentation = presenter
        .present(Identity::new("User", &secret), TOKEN, &Channel::clear())
        .expect("the password should be presented");
    sent(presentation.step(&[]).expect("the NEGOTIATE should go"));
    let garbled = presentation
        .step(b"not a challenge")
        .expect_err("a garbled CHALLENGE should be refused");
    assert!(garbled.message.contains("NTLMSSP signature"), "{garbled}");
}

/// A Party's or a Location's `password` identity goes out by it in a
/// security token, and no `ntlm` identity is needed outward.
#[test]
fn the_presenter_is_the_gates_mechanism_presenting_a_password_in_a_security_token() {
    assert_eq!(presenter().mechanism(), gate().mechanism());
    assert_eq!(presenter().presents(), mechanism::password());
    assert_eq!(presenter().forms(), &[TOKEN]);
    assert_eq!(TOKEN.frame, Frame::Token);

    let presenters = Presenters::new(vec![Arc::new(presenter()) as Arc<dyn Presenter>]);
    let forms = presenters.forms(&mechanism::password(), &[Frame::Token]);
    let forms: Vec<Form> = forms.into_iter().map(|(_, form)| form).collect();
    assert_eq!(forms, vec![TOKEN]);
    assert!(
        presenters
            .forms(&mechanism::ntlm(), &[Frame::Token])
            .is_empty()
    );
}
