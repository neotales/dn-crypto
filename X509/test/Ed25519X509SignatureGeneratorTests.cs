using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;


namespace Neotales.Crypto.X509.Tests
{

    public class Ed25519X509SignatureGeneratorTests
    {
        [Fact]
        public void SignData_Uses_Rfc8410_Algorithm_And_Ed25519()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var data = "certificate TBS"u8.ToArray();

            using var generator = new Ed25519X509SignatureGenerator(seed);
            var signature = generator.SignData(data, HashAlgorithmName.SHA256);
            var publicKey = generator.PublicKey;
            var oid = publicKey.Oid;

            Assert.NotNull(oid);
            Assert.Equal("1.3.101.112", oid.Value);
            Assert.Null(publicKey.EncodedParameters);
            Assert.Equal(32, publicKey.EncodedKeyValue.RawData.Length);
            Assert.Equal(
                Convert.FromHexString("300506032B6570"),
                generator.GetSignatureAlgorithmIdentifier(HashAlgorithmName.SHA256));
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, data, publicKey.EncodedKeyValue.RawData, signature));
        }

        [Fact]
        public void Create_Produces_Strict_Rfc8410_Certificate()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            using var generator = new Ed25519X509SignatureGenerator(seed);
            var subject = new X500DistinguishedName("CN=Ed25519 Test");
            var request = new CertificateRequest(subject, generator.PublicKey, HashAlgorithmName.SHA256);

            using var certificate = request.Create(
                subject,
                generator,
                DateTimeOffset.UtcNow.AddMinutes(-1),
                DateTimeOffset.UtcNow.AddDays(1),
                [0x01]);

            var certificateReader = new AsnReader(certificate.RawData, AsnEncodingRules.DER);
            var certificateSequence = certificateReader.ReadSequence();
            var tbsCertificate = certificateSequence.ReadEncodedValue().ToArray();
            var signatureAlgorithm = certificateSequence.ReadSequence();
            AssertAlgorithmIdentifier(signatureAlgorithm);
            var signature = certificateSequence.ReadBitString(out var unusedBitCount);
            Assert.Equal(0, unusedBitCount);
            Assert.False(certificateSequence.HasData);
            Assert.False(certificateReader.HasData);

            var tbsReader = new AsnReader(tbsCertificate, AsnEncodingRules.DER);
            var tbsSequence = tbsReader.ReadSequence();
            if (tbsSequence.PeekTag().HasSameClassAndValue(
                new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                tbsSequence.ReadEncodedValue();
            }
            tbsSequence.ReadIntegerBytes();
            AssertAlgorithmIdentifier(tbsSequence.ReadSequence());
            tbsSequence.ReadEncodedValue();
            tbsSequence.ReadEncodedValue();
            tbsSequence.ReadEncodedValue();
            var subjectPublicKeyInfo = tbsSequence.ReadSequence();
            AssertAlgorithmIdentifier(subjectPublicKeyInfo.ReadSequence());
            var publicKey = subjectPublicKeyInfo.ReadBitString(out unusedBitCount);
            Assert.Equal(0, unusedBitCount);
            Assert.False(subjectPublicKeyInfo.HasData);

            Assert.Equal(generator.PublicKey.EncodedKeyValue.RawData, publicKey);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, tbsCertificate, publicKey, signature));
        }

        [Fact]
        public void Dispose_Clears_Generator_Use()
        {
            var generator = new Ed25519X509SignatureGenerator(new byte[32]);
            generator.Dispose();

            Assert.Throws<ObjectDisposedException>(() =>
                generator.SignData([], HashAlgorithmName.SHA256));
        }

        private static void AssertAlgorithmIdentifier(AsnReader algorithmIdentifier)
        {
            Assert.Equal("1.3.101.112", algorithmIdentifier.ReadObjectIdentifier());
            Assert.False(algorithmIdentifier.HasData);
        }
    }

}
