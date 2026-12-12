# Neotales.Crypto

## What it does

Symmetric and authenticated encryption, key derivation, hashes, key wrapping,
signatures, key agreement and a post-quantum key encapsulation mechanism, with
no third-party cryptography dependency.

## What it does not do

It is not a general purpose cryptography framework and it does not choose an
algorithm by type name. AES-GCM-SIV (RFC 8452) is deliberately absent until
there is a dedicated POLYVAL API for it; it must not be added as an
`AeadCipher` enum placeholder. SHA-1 and MD5 exist only to name a hash a caller
has already chosen, to read a legacy container.

## Install

```bash
dotnet add package Neotales.Crypto
```

The package targets `net11.0` and is published for trimmed and native AOT hosts.
It is marked trimmable and AOT compatible, and the group runs a lane that
publishes a smoke application, runs it, and fails on a non-zero exit code.

## Supported algorithms

- Hashes: SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256,
  SHA3-224, SHA3-256, SHA3-384, SHA3-512, BLAKE2, and BLAKE3. MD5 and SHA-1
  are legacy compatibility choices only.
- Key derivation: PBKDF2, HKDF, scrypt, Argon2, bcrypt, and OpenSSH bcrypt PBKDF.
- Encryption: AES-CBC with encrypt-then-MAC, AES-CTR, AES-GCM, AES-SIV,
  ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305, and Salsa20. Use
  authenticated encryption for new data. AES-SIV has a dedicated RFC 5297
  CMAC/S2V API.
- Key wrapping: RFC 3394 AES Key Wrap and RFC 5649 AES Key Wrap with Padding
  for supported AES key-encryption-key sizes. These algorithms wrap keys only.
- RSA-OAEP with explicit labels through `RsaOaep`, including SHA-256/MGF1
  operation over `RSAParameters`.
- Key encoding: bounded, single-block PEM envelopes and strict single-value DER
  validation through `PemCodec`.
- Public keys: common SubjectPublicKeyInfo PEM generation for RSA, ECDSA, and
  Ed25519, with strict RFC 8410 Ed25519 import/export.
- Keys: BCL-backed RSA and ECDSA encoding, PKCS#8 Ed25519 seed generation,
  RFC 8032 Ed25519 signing through the common `DigitalSignature` API, and RFC
  7748 X25519 key agreement and strict Ed25519-to-X25519 conversion through
  the common `KeyAgreement` API.
- Post-quantum KEMs: Streamlined NTRU Prime `sntrup761` with NIST KAT coverage
  for the `sntrup761x25519` SSH primitive. The API uses caller-owned key,
  ciphertext, and shared-secret buffers; no secret-key allocation is hidden
  behind the operation.

The [test project](../test/) contains algorithm and interoperability tests.

## Usage

Authenticated encryption, the shape most callers want:

```csharp
using System;
using Neotales.Crypto;

Span<byte> key = stackalloc byte[32];
Span<byte> nonce = stackalloc byte[12];
System.Security.Cryptography.RandomNumberGenerator.Fill(key);
System.Security.Cryptography.RandomNumberGenerator.Fill(nonce);

var plaintext = "my data"u8;
Span<byte> ciphertext = new byte[plaintext.Length + AeadCipher.TagSizeInBytes];

AeadCipher.Encrypt(
    AeadAlgorithm.ChaCha20Poly1305,
    key,
    nonce,
    plaintext,
    ReadOnlySpan<byte>.Empty,
    ciphertext[..plaintext.Length],
    ciphertext[plaintext.Length..]);
```

A passphrase-based provider, where the derivation parameters travel in the
ciphertext so a reader needs nothing but the passphrase:

```csharp
using Neotales.Crypto;

var options = new AesGcmEncryptionProviderOptions().WithKey("a passphrase");
var provider = new AesGcmEncryptionProvider(options);

var encrypted = provider.Encrypt("my data"u8);
var decrypted = provider.Decrypt(encrypted);
```

## Security and compatibility policy

The package uses the platform cryptography where the platform provides the
required primitive. Algorithms the platform does not provide are implemented
here and verified against their published specifications and interoperability
vectors. The build refuses a third-party package reference, so a cryptography
dependency cannot be introduced by accident.

Public APIs are designed for trimming and native AOT. They do not use
reflection, dynamic loading, runtime code generation, or algorithm selection by
type name.

Callers must treat passwords, private keys, and plaintext as secret material.
They should bound untrusted work factors and input sizes before invoking
memory-hard derivations or parsers. `AesGcmEncryptionProvider` in particular
reads its derivation parameters out of the ciphertext, so a caller accepting a
value from an untrusted source must bound them before calling it. Every member
that accepts or returns key material documents its ownership and disposal.

Algorithms that are weak, obsolete, or needed only for legacy import are not
enabled for new cryptographic operations. Security fixes may restrict unsafe
inputs in a servicing release. Compatibility changes that alter successful
cryptographic output require a documented migration path and a new major
version when semantic-versioning policy requires it.

## ChaCha20 and Salsa20 short-call output change

The legacy `ChaCha20` and `Salsa20` transforms, and the `ChaCha20Csrng` and
`Salsa20Csrng` wrappers, now continue the keystream at the correct offset across
calls. Releases before this fix restarted the keystream at the beginning of the
current 64-byte block on every call, so a short call reused keystream. That was
unsafe and is not restored for new encryption.

Affected call patterns:

- `ChaCha20` or `Salsa20` used through `ICryptoTransform` for more than one
  `TransformBlock` or `TransformFinalBlock` call, where any call ends mid-block.
- `ChaCha20Csrng.GetBytes` or `Salsa20Csrng.GetBytes` called with a length that
  is not a multiple of 64 bytes, or called after a previous call left a partial
  block.

Unaffected call patterns:

- One transform call for the whole message.
- A call sequence whose lengths keep the stream on 64-byte boundaries.
- `ChaCha20StreamCipher` and `Salsa20StreamCipher`, which already advanced the
  keystream correctly and did not change.

Recovery of existing data requires the original call lengths, not just the
ciphertext. Ciphertext and deterministic RNG output produced by the old code can
be recovered by replaying the original sequence of call boundaries under the old
per-call reset, for example with the old package version pinned for a migration
tool. The boundaries are part of the effective keystream schedule, so they cannot
be inferred from the output. Once recovered, re-encrypt or re-generate with the
corrected code and a fresh key and nonce.

The ChaCha20 and Salsa20 transforms, including the `*StreamCipher` types,
preflight a request against the remaining block counter. If the request cannot be
satisfied, the call throws `CryptographicException` before modifying the
destination.

## AES-CBC HMAC input change

`AesCbcEncryptionProvider` now authenticates an unambiguous encoding of the
metadata length, IV, metadata, and ciphertext. Releases before this fix computed
the HMAC over the ciphertext only, which left the IV and metadata unauthenticated
and did not bind the metadata/ciphertext boundary. The binary layout and the
header version are unchanged, but the authenticated input is not: a blob written
by an earlier release does not verify and is not decrypted by this version. The
type also no longer claims byte compatibility with the Go `aescbc`
implementation, whose authentication input does not include this length-bound
encoding.

Recovery path: in a trusted migration environment, decrypt the existing blob with
the pinned previous package version, then re-encrypt the plaintext with the
current version. Do not disable or bypass the HMAC check. There is no supported
way to read an old blob without the previous verifier.

## Verifying it locally

Run these commands from the repository root:

```bash
dotnet build Crypto/src/Neotales.Crypto.csproj -c Release
dotnet test --project Crypto/test/Neotales.Crypto.Tests.csproj -c Release
```

The original repository's generated smoke and native AOT lanes are not included
in this extraction.

## License

MIT.
