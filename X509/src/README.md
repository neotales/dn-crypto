# Neotales.Crypto.X509

## What it does

Certificate request building, self signed and chained certificate generation,
and the Ed25519 signature generator the platform does not provide.

It is a builder over `System.Security.Cryptography.X509Certificates`, not a
replacement for it: parsing, storage and validation stay on the platform types.
It is not a certificate authority, it does not manage trust stores, and it does
not implement an algorithm the platform already has.

## Install

```bash
dotnet add package Neotales.Crypto.X509
```

The package targets `net11.0` and is published for trimmed and native AOT hosts.

## Usage

A self signed certificate:

```csharp
using System;
using Neotales.Crypto.X509;
using System.Security.Cryptography.X509Certificates;

using var builder = new CertificateRequestBuilder()
    .WithSubject("CN=localhost")
    .WithDnsNames("localhost")
    .WithRsa(2048)
    .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(30))
    .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment);

using X509Certificate2 certificate = builder.BuildCertificate();
```

A chain, where the second certificate is signed by the first:

```csharp
using System;
using Neotales.Crypto.X509;
using System.Security.Cryptography.X509Certificates;

var now = DateTimeOffset.UtcNow;

using var root = new CertificateRequestBuilder()
    .WithSubject("CN=Local Root")
    .AsCertificateAuthority()
    .WithKeyUsage(X509KeyUsageFlags.KeyCertSign, critical: true)
    .WithRsa(3072)
    .WithDateRange(now, now.AddYears(5));

using X509Certificate2 rootCertificate = root.BuildCertificate();

using var leaf = new CertificateRequestBuilder()
    .WithSubject("CN=localhost")
    .WithDnsNames("localhost")
    .WithRsa(2048)
    .WithIssuer(rootCertificate)
    .WithDateRange(now, now.AddDays(30));

using X509Certificate2 leafCertificate = leaf.BuildCertificate();
```

Every `With` member returns the interface, so a certificate is described in one
expression. Dispose both the builder and the returned certificate. Certificates
returned by `BuildCertificate` include a private key and must be handled as
sensitive material. The caller retains ownership of a certificate passed to
`WithIssuer` and must keep it usable until `BuildCertificate` completes.

For mixed algorithms, pass a caller-owned `ICertificateSigner` to
`WithSigner` for the subject and a matching certificate and signer to
`WithIssuer(issuer, signer)`. The builder checks that the signer's public key
matches the certificate and never disposes caller-supplied signers.
`WithEd25519(seed)` copies the seed and clears its copy when the builder is
disposed; Ed25519 and custom signer certificates do not carry a private key.
`WithMLDsa(MLDsaAlgorithm.MLDsa65)` generates a builder-owned ML-DSA key and
requires platform ML-DSA support. Custom signers with ASN.1 signature
parameters are not supported by the adapter; use `RsaCertificateSigner` for
RSA-PSS.

```csharp
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Neotales.Crypto.X509;

using var issuerKey = RSA.Create(2048);
using var issuerSigner = new RsaCertificateSigner(
    issuerKey, RSASignaturePadding.Pkcs1, HashAlgorithmName.SHA256);
using var issuerBuilder = new CertificateRequestBuilder();
issuerBuilder.WithSubject("CN=Issuer").AsCertificateAuthority()
    .WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(issuerSigner);
using var issuer = issuerBuilder.BuildCertificate();

using var leafBuilder = new CertificateRequestBuilder();
leafBuilder.WithSubject("CN=Leaf").WithIssuer(issuer, issuerSigner).WithECDsa(256);
using var leaf = leafBuilder.BuildCertificate();

// The platform must support ML-DSA.
using var pqBuilder = new CertificateRequestBuilder();
pqBuilder.WithSubject("CN=PQ").WithMLDsa(MLDsaAlgorithm.MLDsa65);
using var pqCertificate = pqBuilder.BuildCertificate();
```

## Compatibility

The [test project](../test/) covers certificate building and interoperability.

## Security and compatibility policy

The package builds on the platform's X.509 and cryptographic APIs and does not
take a dependency on a third-party cryptography library. Public APIs are safe
for trimming and native AOT: they do not use reflection, dynamic loading,
runtime code generation, or type-name algorithm selection.

Callers own the certificates and keys they import unless an API explicitly
states otherwise. The builder APIs state their ownership and disposal. New
certificate issuance defaults to current, standards-compliant algorithms;
legacy algorithms are restricted to clearly documented compatibility scenarios.

Security fixes may reject malformed or unsafe certificate input in a servicing
release. Behavior changes that alter valid certificate output require a
documented migration path and a major version when semantic-versioning policy
requires it.

## Verifying it locally

Run these commands from the repository root:

```bash
dotnet build X509/src/Neotales.Crypto.X509.csproj -c Release
dotnet test --project X509/test/Neotales.Crypto.X509.Tests.csproj -c Release
```

## License

MIT.
