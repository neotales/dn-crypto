# Rust age parity fixtures

These synthetic fixtures were generated locally with the published MIT-licensed
`neotales-age` 0.0.0-alpha.7 (publication source revision
`29bc07a2fb634d34f526fb79acf723669234f268`). This fixture set and generator
are original synthetic work under this repository's MIT license. The ciphertexts
are randomized; regeneration preserves the test cases and payloads, not bytes.
The seeds and passphrase are public test data, not credentials. Never use them
for real encryption. The scrypt work factor is 10 solely to keep tests fast.

The manifest describes seeds, public recipients, payload length, SHA-256 and
armor. Payload byte i is `(37*i + 11) mod 256`. To regenerate, copy `generator/`
to a disposable directory, create an `out/` directory there, and run
`cargo run --release` with Rust 1.100 and an isolated Cargo home. Copy `out/`
into this fixture directory. Direct crate dependencies are declared in the
provided manifest; transitive versions are not pinned here, so retain the
original Cargo lockfile in a reproducibility record when regenerating.

The C# tests decrypt these Rust-generated fixtures using both buffered and
streaming paths. The reverse direction was tested separately with C#-generated
ciphertexts and the generator's `verify` mode in a scratch workspace; it is not
a Rust-powered CI gate. SSH is the Ed25519 stanza, not SSH RSA. Tagged P-256 and
plugin stanzas are not covered.
