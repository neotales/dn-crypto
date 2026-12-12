using System.Security.Cryptography;

namespace Neotales.KeePass.Tests
{
    public class KdbxLegacyArgon2Tests
    {
        [Fact]
        public async Task Legacy_argon2id_database_opens_but_wrong_password_fails()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "argon2-legacy", "legacy-argon2id-78869f2.kdbx");
            var successBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            await using (var input = File.OpenRead(path))
            using (var database = await KdbxFile.LoadAsync(input, "dn-crypto parity test".AsMemory(), TestContext.Current.CancellationToken))
                Assert.NotNull(database.Root);
            Assert.NotEmpty(successBuffers);
            Assert.All(successBuffers, static buffer => Assert.All(buffer, static value => Assert.Equal(0, value)));
            var failureBuffers = new List<byte[]>();
            using var observer = KdbxMemoryTestHooks.Observe(failureBuffers.Add);
            await using var wrong = File.OpenRead(path);
            await Assert.ThrowsAsync<CryptographicException>(() => KdbxFile.LoadAsync(wrong, "wrong".AsMemory(), TestContext.Current.CancellationToken));
            Assert.NotEmpty(failureBuffers);
            Assert.All(failureBuffers, static buffer => Assert.All(buffer, static value => Assert.Equal(0, value)));
        }
    }
}
