# age Release Gate

This is historical guidance from the source repository, not an established
release gate for this standalone extraction. Some referenced lanes, catalogs,
and tools are not included here. Read it before
cutting a release: it names the matrix a release has to be measured on, the
security defaults and limits, and what counts as interoperability evidence. A
lane that could not run is an exclusion with a reason, never a pass.

## Required Matrix

| Suite | Linux | Windows | macOS | Gate |
| --- | --- | --- | --- | --- |
| Unit, header, payload, armor, SSH key, plugin and streaming tests | Required | Required | Required | `dotnet test crypto/age/Age/test` |
| Round trip against the reference `age` command, both directions, and the post-quantum plugin path | Required | Not run | Not run | The reference tool is a Unix executable; see the interop lane below |
| Trim and native AOT | Required | Required | Required | The analyzers run on every build; the area's AOT lane publishes and runs a smoke application |

## Security Defaults And Limits

- Every read is bounded before the first byte of a header or payload is
  trusted: header size, stanza count, stanza argument count, stanza body size
  and payload size all have defaults, and all five are caller settable through
  `AgeReadOptions`.
- The scrypt work factor lives in the header, so it is attacker controlled.
  `AgeIdentity.FromPassphrase` takes a ceiling, defaults it to 22, and applies
  it *before* the derivation runs. A header above the ceiling is refused.
- The OpenSSH bcrypt round count is attacker controlled for the same reason and
  is capped at 2,048 rounds before `bcrypt_pbkdf` is called.
- RSA recipients require a modulus of at least 2,048 bits, and the modulus and
  the public exponent are range checked before a key is used.
- The header MAC and the payload tag are verified with
  `CryptographicOperations.FixedTimeEquals` and the platform AEAD, in that
  order, and the file key is zeroed on every path out including the throwing
  one.
- A scrypt recipient must be the only recipient on a file, on encrypt and on
  decrypt, because the age specification says so and a file that broke the rule
  would be ambiguous about which passphrase opens it.
- This package selects no weak algorithm for a new operation. The MD5, DES and
  Triple DES in `LegacyRsaPemDecryptor` exist to read a PEM container that was
  already written, and the reason is written beside the suppression.

## Release Evidence

Record the operating system, the reference `age` version, the commands, and
the passing output in the release record. The interop lane pins the reference
tool by version (`age@1.2.1` in `eng/groups/age.json`); a pinned version that
has moved is a lane that has not run, and it says so.

A skipped interop test is an environmental exclusion, not evidence that age
interoperability passed. The four interop tests skip with a named reason when
the oracle is absent, and a release may not claim round-trip interoperability
without the oracle results.

## The compatibility table is part of the release

`crypto/age/docs/compatibility.md` is reviewed on every release. Every
`Supported` row must name a test that is in the tree and passing in that
release's CI run, and a row that has drifted to `Partial` is a claim change and
belongs in the same pull request as the code that caused it.

The post-quantum recipient rows are the ones to check first. They are roadmap
types rather than age v1 types, so they are measured against the roadmap's
definition and the X-Wing draft, not against a specification, and the table
says which is which in the `Reference` column.

## Regression Sources

- The age v1 specification, <https://age-encryption.org/v1> (CC0 / IETF Trust
  for the C2SP document).
- The age project's own `testdata`, for the published example file and the
  reference-generated messages; the version used is recorded in
  `crypto/age/Age/test/TEST-VECTORS.md`.
- OpenSSH's `openssh-key-v1` container and `bcrypt_pbkdf(3)`, as labelled by the
  OpenSSH source.
- RFC 1423, for the encrypted PEM RSA private key form.

The managed regressions cover the format's boundaries. They do not copy
upstream test code or fixtures; the source and licence attribution for every
fixed value is in `crypto/age/Age/test/TEST-VECTORS.md`, and that file is
retained when an upstream case is ported verbatim.
