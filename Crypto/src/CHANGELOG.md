# Neotales.Crypto Changelog

## 0.0.0-alpha.0

The first release in this repository. Nothing about the algorithms changed in
the move; what changed is that the package is now built, gated and released by
this repository's own rules, and that its public surface is a reviewed file
rather than whatever the compiler happened to produce.

- Symmetric and authenticated encryption: AES-CBC with encrypt-then-MAC,
  AES-CTR, AES-GCM, AES-SIV, ChaCha20, ChaCha20-Poly1305, XChaCha20-Poly1305 and
  Salsa20, behind `AeadCipher`, `SymmetricAlgorithm` implementations and stream
  ciphers.
- Hashes: SHA-224, SHA3-224, SHA-512/224, SHA-512/256, BLAKE2b, BLAKE2s and
  BLAKE3, each with a one-shot and a caller-buffer form.
- Key derivation: PBKDF2, HKDF, scrypt, Argon2id, Argon2i, bcrypt and the
  OpenSSH bcrypt PBKDF, plus `PasswordHasher` for stored hashes.
- Key wrapping: RFC 3394 and RFC 5649, with and without padding.
- Signatures and agreement: Ed25519 through `DigitalSignature`, X25519 and
  Ed25519-to-X25519 conversion through `KeyAgreement`, and `sntrup761` for
  post-quantum encapsulation.
- Memory protection: `MemoryProtectedBytes` and `MemoryProtectedText`, which
  hold a value encrypted and compare it by digest.
- Bounded parsers: `PemCodec` for a single labelled PEM block, and strict DER
  validation for what the package writes.
- Every public, protected, protected internal and internal member is documented,
  and the surface is checked in `PublicAPI.Shipped.txt`.

## Earlier history

Carried over from before the move, in reverse order. The versions are the
source's own and are not this repository's.

### 0.0.0-alpha.2

- Replace Pbkdf2Hash with HashType, matching Go implementation IDs.
- Replace AesEncryptionProvider, AesEncryptionHeader, and
  AesEncryptionProviderOptions with a new AesCbcEncryptionProvider that uses
  Span<byte> and BinaryPrimitives.
- Binary format is now compatible with the Go aescbc implementation.
- Support for SHA224, SHA3-224, and BLAKE2B hash algorithms for HMAC and PBKDF2.
- Add metadata support to AesCbcEncryptionProvider.

### 0.0.0-alpha.1

- Add Pbkdf2Hash, which acts as an enum for SHA names and HMACs.
- Add a kdf to AesGcm and additional metadata so the provider can decrypt so
  long as the key is the same.
- Rename Aes256EncryptionProvider to AesEncryptionProvider, move to using Spans
  and BinaryPrimitive methods rather than using the Binary reader.
- Add tests for AesGcm and Aes Encryption providers.

### 0.0.0-alpha.0

- AES 256 CBC Encryption Provider which encrypts then MACs.
- ChaCha20 SymmetricAlgorithm
- Blake 2b
- Salsa20 SymmetricAlgorithm
