# Neotales.Age Changelog

## 0.0.0

- Add the age v1 file format: X25519, `ssh-ed25519` and `ssh-rsa` recipients,
  `scrypt` passphrase recipients, the binary and ASCII armored containers,
  header and payload authentication, and streaming encryption and decryption.
- Add the age plugin protocol, as a client for a plugin recipient or identity
  and as a server a host can wrap in its own `Main`.
- Add the roadmap post-quantum recipients: the X-Wing hybrid of ML-KEM-768 and
  X25519, and the P-256 and ML-KEM-768 with P-256 tagged hybrids. These are
  roadmap types rather than age v1 types, and the compatibility table marks
  them as such.
- Add bounds on every read, and a work factor ceiling on passphrase decryption
  that is applied before the derivation runs.
- Record what is implemented, and what is not, in the compatibility table.
