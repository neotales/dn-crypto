using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// Tests exercise the experimental .NET ML-DSA surface only when supported.
#pragma warning disable SYSLIB5006

namespace Neotales.Crypto.X509.Tests
{
    public class CertificateSignerTests
    {
        [Fact]
        public void Rsa_signer_keeps_wrapped_key_owned_by_caller()
        {
            using var rsa = RSA.Create(2048);
            using (var signer = new RsaCertificateSigner(rsa, RSASignaturePadding.Pkcs1, HashAlgorithmName.SHA256))
            {
                var signature = signer.SignData("synthetic"u8);
                Assert.True(rsa.VerifyData("synthetic"u8, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }

            Assert.Equal(2048, rsa.KeySize);
        }

        [Fact]
        public void Ecdsa_signer_produces_der_and_keeps_key()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using (var signer = new ECDsaCertificateSigner(key, HashAlgorithmName.SHA256))
            {
                var signature = signer.SignData("synthetic"u8);
                Assert.True(key.VerifyData("synthetic"u8, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
                Assert.Equal("1.2.840.10045.4.3.2", signer.SignatureAlgorithmOid.Value);
                Assert.Null(signer.SignatureAlgorithmParameters);
            }

            Assert.NotEmpty(key.SignData("synthetic"u8, HashAlgorithmName.SHA256));
        }

        [Fact]
        public void Ed25519_signer_and_adapter_generate_verified_certificate()
        {
            byte[] seed = new byte[32];
            using var signer = new Ed25519CertificateSigner(seed);
            var signature = signer.SignData("synthetic"u8);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, "synthetic"u8, signer.PublicKey.EncodedKeyValue.RawData, signature));
            using var certificate = CreateCertificate(signer, new CertificateSignerGeneratorAdapter(signer));
            var (tbs, certSignature) = ReadSignature(certificate);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, tbs, signer.PublicKey.EncodedKeyValue.RawData, certSignature));
            Assert.Null(signer.SignatureAlgorithmParameters);
        }

        [Fact]
        public void Custom_signer_adapter_signs_certificate()
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var signer = new CountingSigner(key);
            using var certificate = CreateCertificate(signer, new CertificateSignerGeneratorAdapter(signer));
            var (tbs, signature) = ReadSignature(certificate);
            Assert.True(signer.Calls > 0);
            Assert.True(key.VerifyData(tbs, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        }

        [Fact]
        public void Rsa_pss_parameters_and_certificate_match_bcl()
        {
            using var key = RSA.Create(2048);
            using var signer = new RsaCertificateSigner(key, RSASignaturePadding.Pss, HashAlgorithmName.SHA256);
            var generator = X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pss);
            var reader = new AsnReader(generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256), AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            Assert.Equal("1.2.840.113549.1.1.10", sequence.ReadObjectIdentifier());
            Assert.Equal(sequence.ReadEncodedValue().ToArray(), signer.SignatureAlgorithmParameters);
            using var certificate = CreateCertificate(signer, generator);
            var (tbs, signature) = ReadSignature(certificate);
            Assert.True(key.VerifyData(tbs, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            Assert.Throws<NotSupportedException>(() => new CertificateSignerGeneratorAdapter(signer).GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256));
        }

        [Fact]
        public void Ml_dsa_signers_match_variant_and_leave_keys_open()
        {
            Assert.SkipWhen(!MLDsa.IsSupported, "ML-DSA is unavailable.");
            foreach (var (algorithm, oid) in new[]
            {
                (MLDsaAlgorithm.MLDsa44, "2.16.840.1.101.3.4.3.17"),
                (MLDsaAlgorithm.MLDsa65, "2.16.840.1.101.3.4.3.18"),
                (MLDsaAlgorithm.MLDsa87, "2.16.840.1.101.3.4.3.19"),
            })
            {
                using var key = MLDsa.GenerateKey(algorithm);
                using (var signer = new MLDsaCertificateSigner(key))
                {
                    var signature = signer.SignData("synthetic"u8);
                    Assert.Equal(oid, signer.SignatureAlgorithmOid.Value);
                    Assert.True(key.VerifyData("synthetic"u8, signature, ReadOnlySpan<byte>.Empty));
                    Assert.Null(signer.SignatureAlgorithmParameters);
                }

                Assert.NotEmpty(key.SignData("synthetic"u8.ToArray()));
            }
        }

        private static X509Certificate2 CreateCertificate(ICertificateSigner signer, X509SignatureGenerator generator)
        {
            var name = new X500DistinguishedName("CN=signer test");
            var request = new CertificateRequest(name, signer.PublicKey, HashAlgorithmName.SHA256);
            return request.Create(name, generator, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1), [1]);
        }

        private static (byte[] tbs, byte[] signature) ReadSignature(X509Certificate2 certificate)
        {
            var sequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = sequence.ReadEncodedValue().ToArray();
            sequence.ReadEncodedValue();
            return (tbs, sequence.ReadBitString(out _));
        }

        private sealed class CountingSigner(ECDsa key) : ICertificateSigner
        {
            private readonly ECDsaCertificateSigner inner = new(key, HashAlgorithmName.SHA256);

            public int Calls
            {
                get; private set;
            }

            public PublicKey PublicKey => this.inner.PublicKey;

            public Oid SignatureAlgorithmOid => this.inner.SignatureAlgorithmOid;

            public byte[]? SignatureAlgorithmParameters => null;

            public byte[] SignData(ReadOnlySpan<byte> data)
            {
                this.Calls++;
                return this.inner.SignData(data);
            }

            public void Dispose() => this.inner.Dispose();
        }
    }
}
#pragma warning restore SYSLIB5006
