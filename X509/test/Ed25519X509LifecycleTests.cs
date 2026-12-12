using System.Security.Cryptography;


namespace Neotales.Crypto.X509.Tests
{

    public class Ed25519X509LifecycleTests
    {
        [Fact]
        public void Generator_RepeatedDispose_RejectsFurtherSigning()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var data = "x509-lifecycle"u8.ToArray();

            for (var cycle = 0; cycle < 128; cycle++)
            {
                using var generator = new Ed25519X509SignatureGenerator(seed);
                _ = generator.SignData(data, HashAlgorithmName.SHA256);
                generator.Dispose();
                generator.Dispose();

                Assert.Throws<ObjectDisposedException>(() =>
                    generator.SignData(data, HashAlgorithmName.SHA256));
            }
        }

        [Fact]
        public void Generator_ConcurrentSign_AfterDispose_DoesNotLeak()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var data = "x509-concurrent"u8.ToArray();
            using var generator = new Ed25519X509SignatureGenerator(seed);
            var signed = generator.SignData(data, HashAlgorithmName.SHA256);
            Assert.NotEmpty(signed);
            generator.Dispose();

            Parallel.For(
                0,
                32,
                _ =>
            {
                Assert.Throws<ObjectDisposedException>(() =>
                    generator.SignData(data, HashAlgorithmName.SHA256));
            });
        }
    }

}
