# xmip-core-authenticate-ntlm

Authenticate by NTLM (NT LAN Manager), both sides: a password Xmip holds, presented as the `NTLMv2` response to a server's challenge, and a presented response, verified against the stored hash. A technology of
[xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

`xmip-service` links the presenter, behind `authenticate-ntlm`, which `transport-smb` brings, and not the verifier (open problem 33).

## Presenting a logon

Outward, `NtlmPresenter` presents a Party's `password` identity, or a
Location's own password, in a security token a protocol wraps: SMB's
session setup carries it (ADR-0019 clause 3 and ADR-0068, amendments
2026-12-04; the owner, 2026-12-04: *Each authentication should be in its
module aka repo*). Like a MySQL login plugin, it presents a `password`
identity (`Presenter::presents`): a user and a password are what NTLM
proves, and NTLM is only how, so no `ntlm` identity is needed outward. The
identity's value is the user, `DOMAIN\user`, or a user alone, a user
principal name among them, in no domain where the protocol adds none; its
secret is the password. The exchange is two steps ([MS-NLMP] 3.1.5.1): the
NEGOTIATE, asking for Unicode, the server's target information, NTLM,
extended session security, a 128-bit key and key exchange; then the
AUTHENTICATE answering the server's CHALLENGE. It carries the `NTLMv2`
response over a blob holding the server's target information, made at the
server's time where it says one and otherwise at the time the node's Clock
reads, handed in as the node builds the presenter
(`NtlmPresenter::timed_by`; ADR-0068, amendment 2026-11-15). Where the
server says its time, the client writes a MIC, the message integrity code,
over the three messages, says so in the blob, and sends `Z(24)` as its LM
response; where it says none, no MIC and the `LMv2` response. Where key
exchange is agreed, a session key is drawn fresh and sent sealed with RC4
under the session base key, and the MIC is made under it; it is then
dropped, since nothing signs or seals a protocol's messages with it yet. The
AUTHENTICATE names no workstation, no target service and no channel binding
(open problem 292).

The presenter's tests hold it to MS-NLMP 4.2.4's worked example — the
`LMv2` response, the `NTProofStr` over its `temp`, the sealed session key —
and to this module's own gate, which proves its response and verifies its
MIC, and refuses it where a message was changed on the way.

## Verifying a response

It recomputes the `NTProofStr` of a type 3 message from the NT hash the node
holds for the user and a server challenge the node issued, and spends the
challenge when it proves. The messages are read through
`xmip-core-library-ntlm`, the one NTLM layout the first gate, this module's
presenter and the SMB transport's far end use too, and the arithmetic — the
response, the session base key, the MIC — is computed there once for both
directions. A proven response is then held to its own timestamp, within
thirty-six hours of the node's clock unless said, and, where the node says
which service it is, to the target name the client wrote, compared as a
service principal name ([MS-NLMP] 3.2.5.1.2, ADR-0054). A response whose
blob is not an `NTLMv2` client challenge has neither to be held to, and is
refused however its proof reads.

It is held to its exchange and its channel too. Where the node says which
channel it serves, the hash of its certificate as RFC 5929 names
`tls-server-end-point`, a response bound to another channel or to none is
refused. Where the client says its message carries a MIC and the transport
presents the handshake's first two messages as the proofs `ntlm.negotiate`
and `ntlm.challenge`, the MIC must verify over all three; a node that
requires integrity refuses a response whose MIC cannot be checked. It does
not verify `NTLMv1` or LM responses, and the session key it derives for the
MIC is dropped: this gate signs and seals nothing.

The cryptography: HMAC-MD5 by the estate's one HMAC construction
(`codec::digest::hmac_by`) over RustCrypto's `md-5`, and the RC4 that seals
and opens a key-exchanged session key ([MS-NLMP] 3.4.5.1) through `rc4`.

No transport of the estate serves the NTLM handshake inward yet, so none
writes the two properties; until one does, the MIC is checked only by a
host that presents them itself.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
