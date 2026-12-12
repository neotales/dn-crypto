# Neotales.KeePass changelog

All notable changes to this package are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this package
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- The package. `KdbxFile` reads and writes a whole KDBX database;
  `KdbxReadOptions` bounds everything an untrusted file can ask for;
  `KdbxWriteOptions` and `KdbxCredentials` say how a new one is protected.
- KDBX 3.1, 4.0 and 4.1. The AES-CBC and ChaCha20 outer ciphers, the AES-KDF,
  Argon2d and Argon2id key derivation functions, no compression and gzip, and the
  Salsa20 and ChaCha20 inner random streams.
- Master password, KeePass key file, or both. `KdbxKeyFileCredential` reads the
  raw, hexadecimal and XML key file forms and validates a version 2 file's
  hash prefix.
- The document model: `KeePassDatabase`, `KeePassGroup`, `KeePassEntry`, fields,
  tags, history, attachments, auto-type, custom icons, deleted objects and a
  merge that matches groups and entries by identifier.
- `ProtectedValue` and `KeePassBinaryRecord` hold a value under a per-value
  ChaCha20 key, clear their buffers on disposal, and reveal into a buffer the
  caller owns as well as into a string or a character array.
- `KdbxXml` reads and writes the KDBX XML document on its own, and validates
  one against a schema.

### Known limitations

Known at the time of extraction:
three sites name a parameter an exception's `ParamName` does not, three stream
overrides block on a `ValueTask`, `KdbxColor` has no equality operators, and the
group's interoperability lane pins a reference-tool version one release behind
the one the vendored fixture was made with.
