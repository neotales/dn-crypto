# Neotales.Age

Recipient encryption for the [age v1 file format](https://age-encryption.org/v1):
X25519, SSH Ed25519 and SSH RSA recipients, scrypt passphrase recipients, the
binary and ASCII armored containers, the age plugin protocol, and streaming
encryption and decryption.

## What it does

- **X25519**, the native age recipient, over `age1…` public keys and
  `AGE-SECRET-KEY-1…` private keys.
- **SSH Ed25519 and SSH RSA**, through the `ssh-ed25519` and `ssh-rsa`
  recipient stanzas the specification defines for SSH keys, read from an
  `authorized_keys` line or from an OpenSSH private key.
- **Passphrase**, through the `scrypt` stanza, with the work factor bounded on
  the way in and on the way out.
- **Post-quantum recipients** — the native X-Wing hybrid of ML-KEM-768 and
  X25519, and tagged recipients using P-256 or its ML-KEM-768 hybrid.
- **The age plugin protocol**, as a client and as a server, for a recipient or
  an identity that lives in another process.
- **Both containers**: the binary form, and `-----BEGIN AGE ENCRYPTED FILE-----`
  armor, detected on read.
- **Streaming**, as an incremental writer and reader, a random-access reader
  over a seekable input, and the whole-file overloads.

## What it does not do

- It does not manage key storage, rotation or revocation. Callers are
  responsible for keeping generated keys safe.
- It does not prompt. A caller that needs a passphrase or a PIN supplies a
  callback, and a plugin asks the age client through the protocol.
- It does not write the plugin socket. A host that wants one wraps
  `AgePluginServer` in its own `Main`, which is a few lines and no policy.
- It does not implement the age v1 `plugin` recipient against a *named* plugin
  executable unless the host supplies the directory it is in, because
  `age-plugin-<name>` on the `PATH` is the client process's decision.

## Install

```
dotnet add package Neotales.Age
```

## Quick start

```csharp
using System.IO;
using Neotales.Age;

var key = AgeKey.Create();
using var recipient = AgeRecipient.FromPublicKey(key.PublicKey);
using (var input = File.OpenRead("plain.txt"))
using (var encrypted = File.Create("plain.txt.age"))
{
    AgeFile.Encrypt(input, encrypted, [recipient]);
}

using var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
using var cipher = File.OpenRead("plain.txt.age");
using var output = File.Create("plain.txt.out");
AgeFile.Decrypt(cipher, output, [identity]);
```

Dispose recipients and identities when finished. `AgeKey` holds its keys as
strings, which cannot be wiped by disposal.

## Post-quantum keys

`AgeKey.Create()` generates an ML-KEM-768 + X25519 hybrid key, matching
the default of age v1.3 and later. The platform must support ML-KEM-768,
SHA3-256 and SHAKE-256; otherwise creation throws
`PlatformNotSupportedException`. `AgeKey.CreateX25519()` remains available
for compatibility with legacy X25519-only recipients.

Upstream age v1.4 warns about legacy non-post-quantum keys and plans to block
encryption to them in a future version. An adversary can collect ciphertext
today and potentially decrypt it later using a quantum computer. Generate
hybrid keys and re-encrypt files protected by legacy keys; re-encryption cannot
protect copies an adversary already collected. See the
[upstream post-quantum warning](https://age-encryption.org/pq-warning).

A passphrase, and armor:

```csharp
using System.IO;
using Neotales.Age;

using var recipient = AgeRecipient.FromPassphrase("correct horse battery staple");
using (var input = File.OpenRead("plain.txt"))
using (var encrypted = File.Create("plain.txt.age"))
{
    AgeFile.Encrypt(input, encrypted, [recipient], armored: true);
}

using var identity = AgeIdentity.FromPassphrase("correct horse battery staple", maxWorkFactor: 20);
using var cipher = File.OpenRead("plain.txt.age");
using var output = File.Create("plain.txt.out");
AgeFile.Decrypt(cipher, output, [identity]);
```

An SSH public key from an `authorized_keys` line:

```csharp
using var recipient = AgeRecipient.FromSshPublicKey(
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... user@host");
```

## Bounds

Every read is bounded, and the bounds are the caller's to set:

| Bound | Default | What it stops |
| --- | --- | --- |
| `MaxHeaderBytes` | 2 MiB | a header that never terminates |
| `MaxStanzas` | 1024 | a header of nothing but stanzas |
| `MaxStanzaArguments` | 128 | one stanza carrying the whole file |
| `MaxStanzaBodyBytes` | 2 MiB | one stanza wrapping an unbounded key |
| `MaxPayloadBytes` | `int.MaxValue` | a payload larger than the caller intends to accept |

```csharp
AgeFile.Decrypt(input, output, identities, new AgeReadOptions { MaxPayloadBytes = 64 * 1024 * 1024 });
```

The scrypt work factor in a header is attacker controlled, so
`AgeIdentity.FromPassphrase` takes a ceiling and applies it *before* the
derivation runs. The default ceiling is 22, which is `log2(N)`; a file written
with a higher factor is refused rather than followed.

## Compatibility

The age format is a published specification. The original repository's
compatibility table is not included in this extraction; interoperability tests
may skip when their local reference tools are unavailable.

## Support policy

Security issues go to the repository's security contact, not to a public
issue. The age format is stable: the stanza types in the v1 specification will
not be removed.

`Neotales.Age` follows this repository's versioning: a breaking change to the
public surface is a major version, and every change is in `CHANGELOG.md`.

## Attribution

The age v1 format is specified by the age project and by the C2SP
`age-encryption.org/v1` document. The OpenSSH private key container, the SSH
wire key format and the encrypted PEM RSA container are OpenSSL and OpenSSH
formats, read here and not reimplemented.

The [test project](../test/) contains the interoperability and vector tests.
