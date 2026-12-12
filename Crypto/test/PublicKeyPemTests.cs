using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class PublicKeyPemTests
    {
        [Theory]
        [InlineData(PublicKeyAlgorithm.Rsa)]
        [InlineData(PublicKeyAlgorithm.Ecdsa)]
        [InlineData(PublicKeyAlgorithm.Ed25519)]
        public void Generate_Uses_A_Public_Key_Pem_Label_And_Strict_Der(
            PublicKeyAlgorithm algorithm)
        {
            var pem = PublicKeyPem.Generate(algorithm);
            var fields = PemEncoding.Find(pem);

            Assert.Equal("PUBLIC KEY", pem[fields.Label]);
            PemCodec.ValidateDer(PemCodec.Decode(pem, "PUBLIC KEY"));
        }

        [Fact]
        public void Generate_Rejects_Unknown_Algorithm()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                PublicKeyPem.Generate((PublicKeyAlgorithm)999));
        }

        [Fact]
        public void RsaPublicKey_Generates_An_Importable_Spki_Pem()
        {
            var pem = RsaPublicKey.GeneratePublicKeyPem(2048);

            using var key = RsaPublicKey.ImportPublicKeyPem(pem);

            Assert.Equal(2048, key.KeySize);
        }

        [Fact]
        public void EcdsaPublicKey_Generates_An_Importable_Spki_Pem()
        {
            var pem = EcdsaPublicKey.GeneratePublicKeyPem();

            using var key = EcdsaPublicKey.ImportPublicKeyPem(pem);

            Assert.Equal(256, key.KeySize);
        }

        [Fact]
        public void Ed25519PublicKey_Generates_An_Importable_Spki_Pem()
        {
            var pem = Ed25519PublicKey.GeneratePublicKeyPem();

            var key = Ed25519PublicKey.ImportPublicKeyPem(pem);

            Assert.Equal(Ed25519PublicKey.PublicKeySizeInBytes, key.Length);
        }

        [Fact]
        public void RsaPublicKey_Rejects_A_Key_Size_Below_2048_Bits()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                RsaPublicKey.GeneratePublicKeyPem(1024));
        }

        [Fact]
        public void PublicKey_Import_Rejects_An_Algorithm_Mismatch()
        {
            var rsaPem = RsaPublicKey.GeneratePublicKeyPem(2048);
            var ecdsaPem = EcdsaPublicKey.GeneratePublicKeyPem();

            Assert.Throws<CryptographicException>(() => EcdsaPublicKey.ImportPublicKeyPem(rsaPem));
            Assert.Throws<CryptographicException>(() => RsaPublicKey.ImportPublicKeyPem(ecdsaPem));
        }
    }

}
