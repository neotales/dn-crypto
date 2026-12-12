using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class PrivateKeyPemTests
    {
        [Theory]
        [InlineData(PrivateKeyAlgorithm.Rsa, "RSA PRIVATE KEY")]
        [InlineData(PrivateKeyAlgorithm.Ecdsa, "EC PRIVATE KEY")]
        [InlineData(PrivateKeyAlgorithm.Ed25519, "PRIVATE KEY")]
        public void Generate_Uses_The_Expected_Pem_Label(PrivateKeyAlgorithm algorithm, string expectedLabel)
        {
            var pem = PrivateKeyPem.Generate(algorithm);
            var fields = PemEncoding.Find(pem);

            Assert.Equal(expectedLabel, pem[fields.Label]);
        }

        [Fact]
        public void Generate_Rejects_Unknown_Algorithm()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                PrivateKeyPem.Generate((PrivateKeyAlgorithm)999));
        }

        [Fact]
        public void RsaPrivateKey_Generates_Importable_Pkcs1_Pem()
        {
            var pem = RsaPrivateKey.GeneratePrivateKeyPem(2048);

            using var key = RsaPrivateKey.ImportPrivateKeyPem(pem);

            Assert.Equal(2048, key.KeySize);
        }

        [Fact]
        public void EcdsaPrivateKey_Generates_Importable_Sec1_Pem()
        {
            var pem = EcdsaPrivateKey.GeneratePrivateKeyPem();

            using var key = EcdsaPrivateKey.ImportPrivateKeyPem(pem);

            Assert.Equal(256, key.KeySize);
        }

        [Fact]
        public void PrivateKey_Import_Rejects_An_Algorithm_Mismatch()
        {
            var rsaPem = RsaPrivateKey.GeneratePrivateKeyPem(2048);
            var ecdsaPem = EcdsaPrivateKey.GeneratePrivateKeyPem();

            Assert.Throws<ArgumentException>(() => EcdsaPrivateKey.ImportPrivateKeyPem(rsaPem));
            Assert.Throws<ArgumentException>(() => RsaPrivateKey.ImportPrivateKeyPem(ecdsaPem));
        }

        [Fact]
        public void ImportPkcs8PrivateKeyPem_Imports_Bcl_Rsa_And_Ecdsa_Keys()
        {
            using var rsa = RSA.Create(2048);
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var rsaPem = rsa.ExportPkcs8PrivateKeyPem();
            var ecdsaPem = ecdsa.ExportPkcs8PrivateKeyPem();

            using var importedRsa = RsaPrivateKey.ImportPkcs8PrivateKeyPem(rsaPem);
            using var importedEcdsa = EcdsaPrivateKey.ImportPkcs8PrivateKeyPem(ecdsaPem);

            Assert.Equal(2048, importedRsa.KeySize);
            Assert.Equal(256, importedEcdsa.KeySize);
        }

        [Fact]
        public void ImportPkcs8PrivateKeyPem_Rejects_An_Algorithm_Mismatch()
        {
            using var rsa = RSA.Create(2048);
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

            Assert.Throws<CryptographicException>(() =>
                EcdsaPrivateKey.ImportPkcs8PrivateKeyPem(rsa.ExportPkcs8PrivateKeyPem()));
            Assert.Throws<CryptographicException>(() =>
                RsaPrivateKey.ImportPkcs8PrivateKeyPem(ecdsa.ExportPkcs8PrivateKeyPem()));
        }
    }

}
