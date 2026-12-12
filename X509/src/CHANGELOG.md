# Neotales.Crypto.X509 Changelog

## 0.0.0-alpha.0

The first release in this repository. The builder is the source's, unchanged;
what changed is that it is built, gated and released by this repository's own
rules, and that its public surface and every member of it are documented.

- `CertificateRequestBuilder` and `ICertificateRequestBuilder`: a fluent
  builder for a certificate request, where every `With` member returns the
  interface so a certificate is described in one expression.
- Self signed certificates, and chains, through `WithIssuer`.
- Subject, issuer, serial number, validity period, basic constraints with an
  optional path length, key usage, extended key usage by name or by object
  identifier, subject alternative names, authority information access,
  certificate policies, and arbitrary extensions.
- `Ed25519X509SignatureGenerator`, the RFC 8410 signature generator the platform
  does not provide, which clears its copy of the seed when disposed.
- `CertificateRequestExtensions.ExportToPem`, which exports a request as a PEM
  certificate signing request.

## Earlier history

Carried over from before the move. The version is the source's own and is not
this repository's.

### 0.0.0-alpha.0

- add first pass at a self signed certificate builder.
