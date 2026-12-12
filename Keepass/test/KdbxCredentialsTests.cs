using System.Security.Cryptography;

namespace Neotales.KeePass.Tests
{

    public class KdbxCredentialsTests
    {
        [Fact]
        public async Task Password_component_forms_the_standard_composite_key()
        {
            using var password = new KdbxPasswordCredential("password");
            var actual = await KdbxCompositeKey.CreateAsync(password, cancellationToken: TestContext.Current.CancellationToken);
            var expected = SHA256.HashData(SHA256.HashData("password"u8));

            Assert.Equal(expected, actual);
        }

        [Fact]
        public async Task Provider_components_are_hashed_in_caller_order()
        {
            using var password = new KdbxPasswordCredential("password");
            var first = Enumerable.Repeat((byte)1, 32).ToArray();
            var second = Enumerable.Repeat((byte)2, 32).ToArray();

            var actual = await KdbxCompositeKey.CreateAsync(
                password,
                [new Provider(first), new Provider(second)],
                TestContext.Current.CancellationToken);
            var passwordComponent = SHA256.HashData("password"u8);
            var expected = SHA256.HashData([.. passwordComponent, .. first, .. second]);

            Assert.Equal(expected, actual);
        }

        [Fact]
        public async Task Container_disposes_owned_credentials()
        {
            using var password = new KdbxPasswordCredential("password");
            using var keyFile = KdbxKeyFileCredential.FromBytes(new byte[32]);
            var provider = new Provider([.. Enumerable.Repeat((byte)1, 32)]);
            var credentials = new KdbxCredentials(password, keyFile, provider);

            var composite = await credentials.CreateCompositeKeyAsync(
                TestContext.Current.CancellationToken);
            credentials.Dispose();

            CryptographicOperations.ZeroMemory(composite);
            Assert.Throws<ObjectDisposedException>(password.GetKeyComponent);
            await Assert.ThrowsAsync<ObjectDisposedException>(
                async () => await keyFile.GetKeyComponentAsync(TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Composite_key_zeros_provider_components()
        {
            var component = Enumerable.Repeat((byte)1, 32).ToArray();
            var composite = await KdbxCompositeKey.CreateAsync(null, [new ReturningProvider(component)], TestContext.Current.CancellationToken);

            CryptographicOperations.ZeroMemory(composite);
            Assert.All(component, value => Assert.Equal(0, value));
        }

        private sealed class Provider : IKdbxCredentialProvider
        {
            private readonly byte[] component;

            internal Provider(byte[] component)
            {
                this.component = component;
            }

            public ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default)
            {
                return ValueTask.FromResult(this.component.ToArray());
            }
        }

        private sealed class ReturningProvider : IKdbxCredentialProvider
        {
            private readonly byte[] component;

            internal ReturningProvider(byte[] component)
            {
                this.component = component;
            }

            public ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default)
            {
                return ValueTask.FromResult(this.component);
            }
        }
    }
}
