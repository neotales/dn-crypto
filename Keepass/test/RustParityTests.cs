using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass.Tests
{
    public class RustParityTests
    {
        public static TheoryData<string, string> Cases => new()
        {
            { "aes-aes-gzip-password.kdbx", "password" },
            { "aes-aes-none-keyfile.kdbx", "keyfile" },
            { "aes-argon2d-gzip-composite.kdbx", "composite" },
            { "aes-argon2d-none-password.kdbx", "password" },
            { "chacha-argon2id-gzip-password.kdbx", "password" },
            { "chacha-argon2id-none-password.kdbx", "password" },
            { "kdbx3-aes-none-password.kdbx", "password" },
        };

        [Theory]
        [MemberData(nameof(Cases))]
        public async Task Rust_fixture_preserves_model(string file, string credentialKind)
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "keepass-parity", file);
            using var credentials = CreateCredentials(credentialKind);
            await using var input = File.OpenRead(path);
            using var database = await KdbxFile.LoadAsync(input, credentials, TestContext.Current.CancellationToken);
            var group = Assert.Single(database.Root.Groups);
            Assert.Equal("Nested", group.Name);
            var entry = Assert.Single(group.Entries);
            Assert.Equal("Parity entry", entry.Title);
            Assert.Equal("parity-user", entry.UserName);
            Assert.Equal("synthetic entry value", entry.Password);
            Assert.Equal("https://example.test/parity", entry.Url);
            Assert.Equal("synthetic notes", entry.Get("Notes"));
            Assert.Equal(new[] { "alpha", "beta" }, entry.Tags);
            Assert.Equal("synthetic protected value", entry.Get("ProtectedField"));
            Assert.True(entry.Fields.Single(field => field.Key == "ProtectedField").Value.IsProtected);
            Assert.Equal("Previous title", Assert.Single(entry.History).Title);
            Assert.Equal("parity-value", Assert.Single(entry.CustomData.Items).Value);
            Assert.Equal("parity-key", Assert.Single(entry.CustomData.Items).Key);
            Assert.True(entry.Times.Expires);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000), entry.Times.CreationTime);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000), entry.Times.ExpiryTime);
            Assert.True(database.Meta.RecycleBinEnabled);
            var attachment = Assert.Single(entry.Attachments);
            Assert.Equal("fixture.bin", attachment.Name);
            var data = new byte[attachment.Binary!.Length];
            attachment.Binary.CopyTo(data);
            Assert.Equal(SHA256.HashData(Enumerable.Range(0, 64).Select(i => (byte)i).ToArray()), SHA256.HashData(data));
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public async Task Rust_fixture_tampering_fails_closed(string file, string credentialKind)
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "keepass-parity", file);
            var bytes = await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken);
            using var credentials = CreateCredentials(credentialKind);
            await using (var original = new MemoryStream(bytes, writable: false))
            using (var database = await KdbxFile.LoadAsync(original, credentials, TestContext.Current.CancellationToken))
            {
                Assert.Equal("Parity entry", Assert.Single(Assert.Single(database.Root.Groups).Entries).Title);
            }

            bytes[^10] ^= 1;
            await using var input = new MemoryStream(bytes);
            var exception = await Record.ExceptionAsync(async () =>
            {
                using var result = await KdbxFile.LoadAsync(input, credentials, TestContext.Current.CancellationToken);
            });
            Assert.True(exception is KdbxFormatException or CryptographicException, $"Expected authentication or format failure, got {exception?.GetType().Name ?? "success"}.");
        }

        private static KdbxCredentials CreateCredentials(string kind)
        {
            // This seed and password are public, synthetic fixture inputs, not real credentials.
            var password = kind == "keyfile" ? null : new KdbxPasswordCredential("dn-crypto parity test");
            if (kind == "password")
                return new KdbxCredentials(password);
            var key = SHA256.HashData(Encoding.UTF8.GetBytes("dn-crypto parity keyfile seed"));
            var checksum = SHA256.HashData(key);
            var xml = $"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{Convert.ToHexString(checksum.AsSpan(0, 4))}\">{Convert.ToHexString(key)}</Data></Key></KeyFile>";
            return new KdbxCredentials(password, KdbxKeyFileCredential.FromXml(Encoding.UTF8.GetBytes(xml)));
        }
    }
}
