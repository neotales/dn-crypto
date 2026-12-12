using System.Security.Cryptography;

namespace Neotales.Age.Tests
{
    internal static class AgeTestCapabilities
    {
        public static void RequireMlKem()
        {
            Assert.SkipWhen(
                !MLKem.IsSupported || !Shake256.IsSupported || !SHA3_256.IsSupported,
                "ML-KEM, SHAKE-256, and SHA3-256 support are required for this test.");
        }
    }
}
