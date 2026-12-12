# Neotales.KeePass

Reads and writes the KeePass KDBX database format, versions 3.1, 4.0 and 4.1,
headless and cross-platform. No third party cryptography dependency: AES,
ChaCha20, Salsa20, Argon2, the HMAC block framing and the XML codec are all here
or in [`Neotales.Crypto`](https://www.nuget.org/packages/Neotales.Crypto).

## What it supports

| Area | Support |
| --- | --- |
| Formats | KDBX 3.1, KDBX 4.0, KDBX 4.1 |
| Ciphers | AES-CBC, ChaCha20 |
| Key derivation | AES-KDF, Argon2d, Argon2id |
| Compression | none, gzip |
| Credentials | master password, KeePass key file, either or both |
| Content | groups, entries, custom fields, tags, history, attachments, auto-type, custom data, custom icons, deleted objects |

Every row is a claim with a test behind it, and the table that says so, row by
row, is [`docs/compatibility.md`](../docs/compatibility.md). Anything not listed
there is not supported.

## What it does not do

- It does not talk to a running KeePass client, and it is not a shell extension.
- It does not read KDBX 2.
- It does not implement any cipher, key derivation function, inner random stream
  or compression algorithm the compatibility table does not list. Those are
  refused with `KdbxFormatException` and `Kind` of
  `KdbxFailureKind.Unsupported`, not guessed at.
- It does not merge or rekey a database behind your back. A merge is an explicit
  call, and there is no rekey.

## Install

```sh
dotnet add package Neotales.KeePass
```

## Reading and writing

```csharp
using Neotales.KeePass;

using var database = await KdbxFile.LoadAsync(stream, password);
```

`using` is not optional. A loaded database holds the secrets, and disposing it is
what wipes them: it disposes the binary pool and every field, entry and history
snapshot beneath the root.

Saving needs a fresh inner random stream key, so `SaveAsync` always writes a
KDBX 4.1 file. It does **not** preserve the source file's protection by itself.
Pass the source options back:

```csharp
using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password));

await KdbxFile.SaveAsync(
    database,
    output,
    credentials,
    database.SourceWriteOptions!);
```

Without that, an Argon2id vault is silently written back with AES-KDF, because
`KdbxWriteOptions.Default` is AES-KDF at 600,000 rounds. `SourceWriteOptions` is
the options that would reproduce the protection the file arrived with, and it is
`null` for a database that was not read from a file.

### Finding things

```csharp
var entry = database.FindEntryByPath("app/db/password");
var user = entry.UserName;

using var secret = entry.GetProtected("Password");
secret.ReadChars(buffer);
```

Paths are `/`-separated and matched without regard to case. The root group's own
name may be included or omitted; both resolve. `GetProtected` returns the value
without copying it into a string, which is the difference between a secret that
can be cleared and one that cannot.

### Storing a secret

Assigning `Password` writes an **unprotected** field, which is how KeePass itself
marks a value as not a secret. For a secret, write a protected value:

```csharp
entry.Set("Password", ProtectedValue.FromText(secret, isProtected: true));
```

### Attachments

Add attachment records to the destination database's `BinaryPool` before
attaching them. Saving rejects records from another pool and invalid indices
before writing the KDBX header.

KDBX 3 legacy compressed binaries use a single-member gzip assumption. The reader
checks the decoded output against the final trailer's CRC32 and size; it cannot
attest that the deflate stream reached its terminator. A missing terminator may
therefore be accepted when the complete output matches. Concatenated members are
unsupported and generally fail the output check, but are not reliably detected.
CRC32 and the KDBX 3 hashed-block SHA-256 checks are unkeyed, not authentication
of the complete payload.

### Key files

```csharp
var keyFile = KdbxKeyFileCredential.FromXml(File.ReadAllBytes("key.keyx"));

using var credentials = new KdbxCredentials(
    new KdbxPasswordCredential(password),
    keyFile);
```

A key file whose first non-whitespace byte is `<` is parsed as KeePass XML;
otherwise the bytes are used as they are, decoded from 64 hexadecimal characters,
or hashed, depending on their length. A version 2 XML key file's four-byte
SHA-256 prefix is validated.

## Resource limits

`KdbxReadOptions` bounds everything an untrusted file can ask for, and each
bound is checked before the work it bounds begins.

| Option | Default | Bounds |
| --- | --- | --- |
| `MaxInputBytes` | 64 MiB | total file size |
| `MaxHeaderBytes` | 1 MiB | outer header |
| `MaxBlockBytes` | 1 MiB | one HMAC-framed block |
| `MaxDecompressedBytes` | 64 MiB | decompressed payload, and Argon2 memory |
| `MaxKdfRounds` | 10,000,000 | AES-KDF rounds |
| `MaxArgon2Iterations` | 100 | Argon2 iterations |
| `MaxXmlBytes` | 64 MiB | XML document |
| `MaxAttachmentBytes` | 32 MiB | one protected binary |
| `MaxTotalBinaryBytes` | 64 MiB | all protected binaries |

AES rounds and Argon2 iterations are bounded separately because they do not cost
the same. Raise a ceiling only for a file you trust.

## Secret lifetime

Key material, seeds, derived keys and plaintext byte buffers are zeroed on the
load, save and HMAC paths, including on the failure paths, and
`KdbxZeroizationTests` asserts it by observing the buffers rather than by reading
the code.

The exception is a `string`. A value that has been through `RevealText` or
`entry.Get` is in the managed heap until the collector takes it, and .NET cannot
wipe a string. Prefer `GetProtected`, `RevealBytes`, `ReadBytes` or `ReadChars`
wherever a string is not required.

## Interoperability

Databases written by other implementations are read by tests in this package, from
fixtures committed to the tree and attributed in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) and in
[`test/Fixtures/manifest.json`](../../test/Fixtures/manifest.json). Databases this
package writes are read back by the reference tool in the group's
interoperability lane, which installs `keepassxc-cli` at a pinned version. That
lane is a separate pipeline, so the test that drives it skips with a named reason
everywhere else rather than passing quietly.

## Support policy

Security issues are handled as they are for the rest of this repository: report
them privately rather than in a public issue, and expect a fix rather than a
discussion. A format defect found against a fixture is treated as a defect in this
package, and so is a key derivation that disagrees with a reference tool.

Nothing here is supported indefinitely. The KDBX format has changed three times,
and a future version may use a cipher, a key derivation function or a compression
algorithm this package does not implement. That is reported as
`KdbxFailureKind.Unsupported` with the name of the thing it does not know, not as
a parse error.

## Licence

MIT. See [`LICENSE.md`](../../LICENSE.md). The vendored test databases are
third party and are attributed in
[`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
