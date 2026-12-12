using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class Ed25519PrivateKeyTests
    {
        [Fact]
        public void ImportPrivateKeyPem_Returns_A_32_Byte_Ed25519_Seed()
        {
            var pem = Ed25519PrivateKey.GeneratePrivateKeyPem();
            var seed = Ed25519PrivateKey.ImportPrivateKeyPem(pem);

            try
            {
                Assert.Equal(Ed25519PrivateKey.PrivateKeySeedSizeInBytes, seed.Length);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(seed);
            }
        }

        [Fact]
        public void ImportPrivateKeyPem_Rejects_A_Pkcs8_Key_With_A_Wrong_Algorithm()
        {
            var pem = PemCodec.Encode("PRIVATE KEY", Convert.FromHexString("3003020100"));

            Assert.Throws<ArgumentException>(() => Ed25519PrivateKey.ImportPrivateKeyPem(pem));
        }

        [Fact]
        public void GeneratePrivateKeyPem_Encodes_Rfc8410_Pkcs8_Seed()
        {
            var pem = Ed25519PrivateKey.GeneratePrivateKeyPem();
            var fields = PemEncoding.Find(pem);
            var der = Convert.FromBase64String(pem[fields.Base64Data]);

            try
            {
                Assert.Equal("PRIVATE KEY", pem[fields.Label]);
                var reader = new AsnReader(der, AsnEncodingRules.DER);
                var privateKeyInfo = reader.ReadSequence();
                Assert.Equal(0, privateKeyInfo.ReadInteger());
                var algorithm = privateKeyInfo.ReadSequence();
                Assert.Equal("1.3.101.112", algorithm.ReadObjectIdentifier());
                algorithm.ThrowIfNotEmpty();
                var privateKey = privateKeyInfo.ReadOctetString();
                privateKeyInfo.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();

                var innerReader = new AsnReader(privateKey, AsnEncodingRules.DER);
                var seed = innerReader.ReadOctetString();
                innerReader.ThrowIfNotEmpty();
                Assert.Equal(Ed25519PrivateKey.PrivateKeySeedSizeInBytes, seed.Length);
                CryptographicOperations.ZeroMemory(seed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }
    }

}
