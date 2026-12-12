using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509.Tests
{
    public class RustParityTests
    {
        [Theory]
        [InlineData("rsa-pkcs1-sha256", "RSA", 256)]
        [InlineData("rsa-pkcs1-sha384", "RSA", 384)]
        [InlineData("rsa-pkcs1-sha512", "RSA", 512)]
        [InlineData("rsa-pss-sha256", "RSA", 256)]
        [InlineData("rsa-pss-sha384", "RSA", 384)]
        [InlineData("rsa-pss-sha512", "RSA", 512)]
        [InlineData("p256", "EC", 256)]
        [InlineData("p384", "EC", 256)]
        [InlineData("p521", "EC", 256)]
        [InlineData("ed25519", "Ed25519", 0)]
        public void Rust_self_signed_certificate_fields_and_signature(string name, string algorithm, int bits)
        {
            using var certificate = Load(name);
            Assert.Equal(certificate.Subject, certificate.Issuer);
            Assert.Equal(algorithm == "RSA" ? "CN=Rust RSA" : algorithm == "EC" ? "CN=Rust EC" : "CN=Rust Ed25519", certificate.Subject);
            Assert.Equal(new DateTime(1950, 1, 1, 0, 0, 0, DateTimeKind.Utc), certificate.NotBefore.ToUniversalTime());
            Assert.Equal(new DateTime(2049, 12, 31, 23, 59, 59, DateTimeKind.Utc), certificate.NotAfter.ToUniversalTime());
            AssertTimeTags(certificate, UniversalTagNumber.UtcTime, UniversalTagNumber.UtcTime);
            var expectedSerial = algorithm == "RSA" ? new byte[] { 1 } :
                algorithm == "Ed25519" ? Enumerable.Repeat((byte)0x7f, 20).ToArray() : new byte[] { 0, 128 };
            Assert.Equal(expectedSerial, certificate.SerialNumberBytes.ToArray());
            var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().Single();
            Assert.Equal(X509KeyUsageFlags.DigitalSignature, keyUsage.KeyUsages);
            Assert.True(keyUsage.Critical);
            var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
            Assert.Contains(eku.EnhancedKeyUsages.Cast<Oid>(), static oid => oid.Value == "1.3.6.1.5.5.7.3.1");
            Assert.Contains(certificate.Extensions.Cast<X509Extension>(), static ext => ext.Oid?.Value == "1.2.3.4.5" && ext.RawData.SequenceEqual(new byte[] { 5, 0 }));
            AssertSan(certificate);
            VerifySignature(certificate, certificate, algorithm, bits, name.Contains("-pss-", StringComparison.Ordinal));
        }

        [Fact]
        public void Rust_chain_and_time_boundary_fields()
        {
            using var root = Load("root");
            using var sub = Load("sub");
            using var leaf = Load("leaf");
            Assert.Equal("CN=Rust Root", root.Subject);
            Assert.Equal("CN=Rust Sub", sub.Subject);
            Assert.Equal("CN=Rust Leaf", leaf.Subject);
            Assert.Equal(new byte[] { 1 }, root.SerialNumberBytes.ToArray());
            Assert.Equal(new byte[] { 1 }, sub.SerialNumberBytes.ToArray());
            Assert.Equal(new byte[] { 1 }, leaf.SerialNumberBytes.ToArray());
            foreach (var certificate in new[] { root, sub, leaf })
            {
                Assert.Equal(new DateTime(1950, 1, 1, 0, 0, 0, DateTimeKind.Utc), certificate.NotBefore.ToUniversalTime());
                Assert.Equal(new DateTime(2049, 12, 31, 23, 59, 59, DateTimeKind.Utc), certificate.NotAfter.ToUniversalTime());
                AssertSan(certificate);
                Assert.Contains(certificate.Extensions.Cast<X509Extension>(), static ext => ext.Oid?.Value == "1.2.3.4.5" && ext.RawData.SequenceEqual(new byte[] { 5, 0 }));
                Assert.Contains(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(), static oid => oid.Value == "1.3.6.1.5.5.7.3.1");
            }

            Assert.Equal(X509KeyUsageFlags.KeyCertSign, root.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
            Assert.Equal(X509KeyUsageFlags.KeyCertSign, sub.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
            Assert.Equal(X509KeyUsageFlags.DigitalSignature, leaf.Extensions.OfType<X509KeyUsageExtension>().Single().KeyUsages);
            Assert.Equal(root.Subject, sub.Issuer);
            Assert.Equal(sub.Subject, leaf.Issuer);
            Assert.Equal(2, root.Extensions.OfType<X509BasicConstraintsExtension>().Single().PathLengthConstraint);
            Assert.Equal(1, sub.Extensions.OfType<X509BasicConstraintsExtension>().Single().PathLengthConstraint);
            VerifySignature(root, root, "EC", 256, false);
            VerifySignature(sub, root, "EC", 256, false);
            VerifySignature(leaf, sub, "EC", 256, false);
            using var edge = Load("validity-edge");
            AssertTimeTags(edge, UniversalTagNumber.GeneralizedTime, UniversalTagNumber.GeneralizedTime);
            Assert.Equal(new DateTime(1949, 12, 31, 23, 59, 59, DateTimeKind.Utc), edge.NotBefore.ToUniversalTime());
            Assert.Equal(new DateTime(2050, 1, 1, 0, 0, 0, DateTimeKind.Utc), edge.NotAfter.ToUniversalTime());
            VerifySignature(edge, edge, "EC", 256, false);
        }

        [Fact]
        public void Rust_csr_loads_with_signature_validation()
        {
            var request = CertificateRequest.LoadSigningRequest(
                File.ReadAllBytes(PathFor("request")), HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
            Assert.Contains("Rust CSR", request.SubjectName.Name);
            Assert.Contains(request.CertificateExtensions, static extension => extension.Oid?.Value == "2.5.29.17");
        }

        [Fact]
        public void Rust_csr_with_modified_signature_is_rejected()
        {
            var bytes = File.ReadAllBytes(PathFor("request"));
            bytes[^1] ^= 1;
            Assert.Throws<CryptographicException>(() => CertificateRequest.LoadSigningRequest(
                bytes, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions));
        }

        private static X509Certificate2 Load(string name) => X509CertificateLoader.LoadCertificateFromFile(PathFor(name));

        private static string PathFor(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", "rust-parity", name + ".der");

        private static void AssertTimeTags(X509Certificate2 certificate, UniversalTagNumber before, UniversalTagNumber after)
        {
            var certificateSequence = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = certificateSequence.ReadSequence();
            _ = tbs.ReadEncodedValue(); // version
            _ = tbs.ReadEncodedValue(); // serial
            _ = tbs.ReadEncodedValue(); // signature algorithm
            _ = tbs.ReadEncodedValue(); // issuer
            var validity = tbs.ReadSequence();
            Assert.True(validity.PeekTag().HasSameClassAndValue(new Asn1Tag(before)));
            _ = validity.ReadEncodedValue();
            Assert.True(validity.PeekTag().HasSameClassAndValue(new Asn1Tag(after)));
            _ = validity.ReadEncodedValue();
            validity.ThrowIfNotEmpty();
        }

        private static void AssertSan(X509Certificate2 certificate)
        {
            var san = certificate.Extensions.Cast<X509Extension>().Single(static extension => extension.Oid?.Value == "2.5.29.17");
            var names = new AsnReader(san.RawData, AsnEncodingRules.DER).ReadSequence();
            Assert.Equal("example.test", names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 2)));
            Assert.Equal("user@example.test", names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 1)));
            Assert.Equal(new byte[] { 192, 0, 2, 1 }, names.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 7)));
            Assert.Equal("https://example.test/", names.ReadCharacterString(UniversalTagNumber.IA5String, new Asn1Tag(TagClass.ContextSpecific, 6)));
            var other = names.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            Assert.Equal("1.3.6.1.4.1.311.20.2.3", other.ReadObjectIdentifier());
            var value = other.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0, true));
            Assert.Equal("user@example.test", value.ReadCharacterString(UniversalTagNumber.UTF8String));
            value.ThrowIfNotEmpty();
            other.ThrowIfNotEmpty();
            names.ThrowIfNotEmpty();
        }

        private static void VerifySignature(X509Certificate2 certificate, X509Certificate2 issuer, string algorithm, int bits, bool pss)
        {
            var reader = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var tbs = reader.ReadEncodedValue().ToArray();
            _ = reader.ReadEncodedValue();
            var signature = reader.ReadBitString(out var unused);
            Assert.Equal(0, unused);
            reader.ThrowIfNotEmpty();
            if (algorithm == "Ed25519")
            {
                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, tbs, issuer.PublicKey.EncodedKeyValue.RawData, signature));
                return;
            }

            var hash = bits switch
            {
                384 => HashAlgorithmName.SHA384,
                512 => HashAlgorithmName.SHA512,
                _ => HashAlgorithmName.SHA256,
            };
            if (algorithm == "RSA")
            {
                using var rsa = issuer.GetRSAPublicKey()!;
                Assert.True(rsa.VerifyData(tbs, signature, hash, pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1));
            }
            else
            {
                using var ec = issuer.GetECDsaPublicKey()!;
                Assert.True(ec.VerifyData(tbs, signature, hash, DSASignatureFormat.Rfc3279DerSequence));
            }
        }
    }
}
