using System.Formats.Asn1;
using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class LegacyDsaPrivateKeyTests
    {
        [Fact]
        public void GeneratePrivateKeyPem_Encodes_The_OpenSsl_Dsa_Structure()
        {
            RequireDsaSupport();

            var pem = LegacyDsaPrivateKey.GeneratePrivateKeyPem();
            var fields = PemEncoding.Find(pem);
            var der = Convert.FromBase64String(pem[fields.Base64Data]);

            try
            {
                var reader = new AsnReader(der, AsnEncodingRules.DER);
                var sequence = reader.ReadSequence();

                Assert.Equal(0, sequence.ReadInteger());
                for (var index = 0; index < 5; index++)
                {
                    Assert.False(sequence.ReadIntegerBytes().IsEmpty);
                }

                sequence.ThrowIfNotEmpty();
                reader.ThrowIfNotEmpty();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(der);
            }
        }

        private static void RequireDsaSupport()
        {
            try
            {
                using var key = DSA.Create(2048);
            }
            catch (PlatformNotSupportedException)
            {
                Assert.Skip("DSA key generation is not supported on this platform.");
            }
        }
    }

}
