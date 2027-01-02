# 0021: A key in the machine's TPM

- Date: 2027-01-01
- Status: accepted
- Tenets served: no trusted third party (1); no shared secrets (7)

## Problem

FastATP recommends a pen that cannot leave its device, and ships the seam for
one: `HardwareSigner`, a public key and a signature. It shipped no device
behind it, so that a driver would be the app's dependency and not ours.

For a TPM, which most laptops have, that left the app to make the key, keep
it, find it again at the next start, talk to the chip and read its public
key. The first app that wanted one wrote 136 lines. Every app would write the
same ones, and the usual crate for it needs a C library that the machine
may not have.

## Decision

The `fastatp` crate has a feature, `tpm`, off by default. `tpm::TpmKey` is a
P-256 key in the TPM of a Linux machine, and
`Signer::hardware(TpmKey::kept_in("pen.tpm")?)` is all there is to choosing it.

- **It plugs into the seam, and the seam stays as it was.** `TpmKey` is a
  `HardwareSigner`. `Signer`, `Identity` and the repo know nothing of TPMs. A
  pen in software is still the default, and any other device is still the app's
  to bring. This is the one exception, because the chip is already in the machine.
- **No cryptography of ours.** The chip makes the key and signs. What is here
  asks it to, with five of the TPM's own commands: CreatePrimary, Create, Load,
  Sign and FlushContext.
- **Built on `tpm2-protocol`**, which writes and reads the TPM's messages, in
  Rust alone. Its one dependency is `zeroize`, which FastATP has already. It
  opens nothing; we open `/dev/tpmrm0`. Its author is one person, and it
  releases often, so none of its types are in our API. `tss-esapi`, the
  best known, needs the C library `tpm2-tss`. `tpm2-device` brings OpenSSL.
- **The file is the key, encrypted by its TPM.** It is made for its owner
  alone and never written over. A file that this TPM cannot use is an error
  and never a reason to make another key, since a new key is a new identity.
- **Not in the core.** `fastatp-core` opens nothing, a device included.

## Consequences

- Nobody can copy the pen. Whoever can run a program as its user can still
  have it sign, and the pen is gone with the chip. The docs say both where they
  show the line.
- The commands are sent in the clear between the program and the chip.
  Somebody with probes on the board can see the SHA-256 digest of what is
  signed, and can stop it. A digest changed on the way is caught, because every
  signature is checked against the message before anything is committed.
- The key has no password. A TPM whose administrator set an owner password is
  refused, with an error that says so: there is no way to give it one yet.
- The tests run against `swtpm`, a TPM in a program, in CI.
- Python serves the same key, `fastatp.tpm.TpmKey`, from this implementation
  (ADR 0005), so a `pen.tpm` made by one language opens in the other. It is in
  every wheel, which has no features to choose, and is used only when asked for.
