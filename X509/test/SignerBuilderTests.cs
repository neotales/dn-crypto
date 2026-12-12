using System.Formats.Asn1;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

#pragma warning disable SYSLIB5006 // Tests exercise the platform ML-DSA API when supported.
namespace Neotales.Crypto.X509.Tests
{
    public class SignerBuilderTests
    {
        [Fact]
        public void Legacy_issuer_overload_can_issue_ecdsa_subject()
        {
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithRsa(2048);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer).WithECDsa(256);
            using var certificate = builder.BuildCertificate();
            using var publicKey = issuer.GetRSAPublicKey();
            Assert.NotNull(publicKey);
            var (tbs, signature) = Signature(certificate);
            Assert.True(publicKey.VerifyData(tbs, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        [Fact]
        public void Rsa_issuer_can_issue_ecdsa_subject()
        {
            using var key = RSA.Create(2048);
            using var issuerSigner = new RsaCertificateSigner(key, RSASignaturePadding.Pkcs1, HashAlgorithmName.SHA256);
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(issuerSigner);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer, issuerSigner).WithECDsa(256);
            using var certificate = builder.BuildCertificate();
            Assert.True(certificate.HasPrivateKey);
            var (tbs, signature) = Signature(certificate);
            Assert.True(key.VerifyData(tbs, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }

        [Fact]
        public void Ecdsa_issuer_can_issue_ed25519_subject()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var signer = new ECDsaCertificateSigner(key, HashAlgorithmName.SHA384);
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(signer);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer, signer).WithEd25519(new byte[32]);
            using var certificate = builder.BuildCertificate();
            var (tbs, signature) = Signature(certificate);
            Assert.True(key.VerifyData(tbs, signature, HashAlgorithmName.SHA384, DSASignatureFormat.Rfc3279DerSequence));
            Assert.Equal("1.3.101.112", certificate.PublicKey.Oid.Value);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Ed25519_or_rsa_pss_issuer_can_issue_subject(bool pss)
        {
            using var rsa = RSA.Create(2048);
            using var ed = new Ed25519CertificateSigner(new byte[32]);
            using var rsaSigner = new RsaCertificateSigner(rsa, RSASignaturePadding.Pss, HashAlgorithmName.SHA384);
            ICertificateSigner signer = pss ? rsaSigner : ed;
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(signer);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer, signer);
            if (pss)
                builder.WithEd25519(new byte[32]);
            else
                builder.WithRsa(2048);
            using var certificate = builder.BuildCertificate();
            var (tbs, signature) = Signature(certificate);
            if (pss)
                Assert.True(rsa.VerifyData(tbs, signature, HashAlgorithmName.SHA384, RSASignaturePadding.Pss));
            else
                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, tbs, ed.PublicKey.EncodedKeyValue.RawData, signature));
        }

        [Fact]
        public void Mismatched_issuer_signer_is_rejected()
        {
            using var first = RSA.Create(2048);
            using var second = RSA.Create(2048);
            using var signer = new RsaCertificateSigner(first, RSASignaturePadding.Pkcs1, HashAlgorithmName.SHA256);
            using var wrong = new RsaCertificateSigner(second, RSASignaturePadding.Pkcs1, HashAlgorithmName.SHA256);
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(signer);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            Assert.Throws<ArgumentException>(() => builder.WithIssuer(issuer, wrong));
        }

        [Fact]
        public void Custom_signer_issues_and_remains_caller_owned()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var signer = new CountingSigner(key, null);
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(signer);
            using var issuer = root.BuildCertificate();
            var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer, signer).WithECDsa(256).WithSerialNumber(42);
            using var certificate = builder.BuildCertificate();
            builder.Dispose();
            var (tbs, signature) = Signature(certificate);
            Assert.True(key.VerifyData(tbs, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
            Assert.True(signer.Calls >= 2);
            Assert.False(signer.Disposed);
            Assert.Equal("2A", certificate.SerialNumber);
        }

        [Fact]
        public void Parameterized_custom_signer_is_rejected()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var signer = new CountingSigner(key, [5, 0]);
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=unsupported").WithSigner(signer);
            Assert.Throws<NotSupportedException>(() => builder.BuildCertificate());
        }

        [Fact]
        public void Ed25519_fluent_self_signed_is_verified()
        {
            var seed = new byte[32];
            seed[0] = 42;
            using var expected = new Ed25519CertificateSigner(seed);
            var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=ed").WithEd25519(seed);
            var generated = Assert.IsType<Ed25519CertificateSigner>(
                typeof(CertificateRequestBuilder).GetField("ownedSigner", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(builder));
            using var certificate = builder.BuildCertificate();
            builder.Dispose();
            Assert.Throws<ObjectDisposedException>(() => generated.SignData("synthetic"u8));
            var (tbs, signature) = Signature(certificate);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, tbs, expected.PublicKey.EncodedKeyValue.RawData, signature));
            Assert.False(certificate.HasPrivateKey);
            Assert.Equal(42, seed[0]);
        }

        [Fact]
        public void Ml_dsa_fluent_self_signed_and_issuer_work()
        {
            Assert.SkipWhen(!MLDsa.IsSupported, "ML-DSA is unavailable.");
            using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            using var signer = new MLDsaCertificateSigner(key);
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=root").AsCertificateAuthority().WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithSigner(signer);
            using var issuer = root.BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=leaf").WithIssuer(issuer, signer).WithECDsa(256);
            using var certificate = builder.BuildCertificate();
            var (tbs, signature) = Signature(certificate);
            Assert.True(key.VerifyData(tbs, signature, ReadOnlySpan<byte>.Empty));
            using var fluent = new CertificateRequestBuilder();
            fluent.WithSubject("CN=fluent").WithMLDsa(MLDsaAlgorithm.MLDsa65);
            var generated = Assert.IsAssignableFrom<MLDsa>(
                typeof(CertificateRequestBuilder).GetField("ownedMlDsa", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(fluent));
            using var selfSigned = fluent.BuildCertificate();
            using var publicKey = selfSigned.GetMLDsaPublicKey();
            Assert.NotNull(publicKey);
            var (selfTbs, selfSignature) = Signature(selfSigned);
            Assert.True(publicKey.VerifyData(selfTbs, selfSignature, ReadOnlySpan<byte>.Empty));
            fluent.Dispose();
            Assert.Throws<ObjectDisposedException>(() => generated.SignData("synthetic"u8.ToArray()));
        }

        private static (byte[] tbs, byte[] signature) Signature(X509Certificate2 certificate)
        {
            var sequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = sequence.ReadEncodedValue().ToArray();
            sequence.ReadEncodedValue();
            return (tbs, sequence.ReadBitString(out _));
        }

        private sealed class CountingSigner(ECDsa key, byte[]? parameters) : ICertificateSigner
        {
            private readonly ECDsaCertificateSigner inner = new(key, HashAlgorithmName.SHA256);

            public int Calls
            {
                get; private set;
            }

            public bool Disposed
            {
                get; private set;
            }

            public PublicKey PublicKey => this.inner.PublicKey;

            public Oid SignatureAlgorithmOid => this.inner.SignatureAlgorithmOid;

            public byte[]? SignatureAlgorithmParameters => parameters;

            public byte[] SignData(ReadOnlySpan<byte> data)
            {
                this.Calls++;
                return this.inner.SignData(data);
            }

            public void Dispose()
            {
                this.Disposed = true;
                this.inner.Dispose();
            }
        }
    }
}
#pragma warning restore SYSLIB5006
