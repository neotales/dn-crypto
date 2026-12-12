using System.Reflection;

namespace Neotales.Age.Tests
{

    public sealed class AgeIdentityDisposalTests
    {
        [Fact]
        public void Disposing_an_x25519_identity_clears_its_private_key()
        {
            var key = AgeKey.CreateX25519();
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
            var privateKey = Field(identity, "privateKey");

            identity.Dispose();

            Assert.All(privateKey, value => Assert.Equal(0, value));
        }

        [Fact]
        public void Disposing_a_passphrase_identity_clears_the_passphrase()
        {
            var identity = AgeIdentity.FromPassphrase("correct horse battery staple");
            var password = Field(identity, "password");

            identity.Dispose();

            Assert.All(password, value => Assert.Equal(0, value));
        }

        [Fact]
        public void Disposing_an_injected_file_key_identity_clears_the_file_key()
        {
            var identity = AgeIdentity.FromFileKey(new byte[16]);
            var fileKey = Field(identity, "fileKey");

            identity.Dispose();

            Assert.All(fileKey, value => Assert.Equal(0, value));
        }

        [Fact]
        public void Disposing_an_ml_kem_identity_clears_the_seed_and_derived_key()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var seed = Field(identity, "seed");
            var x25519PrivateKey = Field(identity, "x25519PrivateKey");

            identity.Dispose();

            Assert.All(seed, value => Assert.Equal(0, value));
            Assert.All(x25519PrivateKey, value => Assert.Equal(0, value));
        }

        private static byte[] Field(object value, string name)
        {
            var field = value.GetType().GetField(
                name,
                BindingFlags.Instance | BindingFlags.NonPublic);
            Assert.NotNull(field);
            return Assert.IsType<byte[]>(field.GetValue(value));
        }
    }

}
