# Rust X.509 test fixtures

The DER files were generated with the published `neotales-x509`
`0.0.0-alpha.7` certificate builder. All names, addresses and keys are synthetic.
The generator creates keys in memory and writes only certificates and a CSR;
no private keys are included.

The RSA files cover PKCS#1 v1.5 and PSS with SHA-256, SHA-384 and SHA-512.
The elliptic-curve files cover P-256, P-384, P-521 and Ed25519. `root`, `sub`,
and `leaf` form an ECDSA CA chain. `validity-edge` spans the 1949/1950 and
2049/2050 ASN.1 time boundaries. `request.der` is an ECDSA CSR.
