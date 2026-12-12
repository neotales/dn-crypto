using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass.Tests
{

    public class KdbxKeyFileCredentialTests
    {
        [Fact]
        public async Task Raw_hexadecimal_and_arbitrary_key_files_produce_components()
        {
            var raw = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            using var rawCredential = KdbxKeyFileCredential.FromBytes(raw);
            using var hexCredential = KdbxKeyFileCredential.FromBytes(Encoding.ASCII.GetBytes(Convert.ToHexString(raw).ToLowerInvariant()));
            using var arbitraryCredential = KdbxKeyFileCredential.FromBytes("arbitrary key file"u8);

            Assert.Equal(raw, await rawCredential.GetKeyComponentAsync(TestContext.Current.CancellationToken));
            Assert.Equal(raw, await hexCredential.GetKeyComponentAsync(TestContext.Current.CancellationToken));
            Assert.Equal(SHA256.HashData("arbitrary key file"u8), await arbitraryCredential.GetKeyComponentAsync(TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Xml_v1_and_v2_key_files_validate_their_data()
        {
            var key = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            var v1 = $"<KeyFile><Key><Data>{Convert.ToBase64String(key)}</Data></Key></KeyFile>";
            var hash = Convert.ToHexString(SHA256.HashData(key).AsSpan(0, 4));
            var v2 = $"<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data Hash=\"{hash}\">{Convert.ToHexString(key)}</Data></Key></KeyFile>";
            using var first = KdbxKeyFileCredential.FromXml(Encoding.UTF8.GetBytes(v1));
            using var second = KdbxKeyFileCredential.FromXml(Encoding.UTF8.GetBytes(v2));

            Assert.Equal(key, await first.GetKeyComponentAsync(TestContext.Current.CancellationToken));
            Assert.Equal(key, await second.GetKeyComponentAsync(TestContext.Current.CancellationToken));
            Assert.Throws<KdbxFormatException>(() => KdbxKeyFileCredential.FromXml(Encoding.UTF8.GetBytes(v2.Replace(hash, "00000000", StringComparison.Ordinal))));
        }

        [Fact]
        public void Xml_key_file_rejects_oversize_input()
        {
            var xml = Encoding.UTF8.GetBytes(new string('x', (64 * 1024) + 1));
            var error = Assert.Throws<KdbxFormatException>(
                () => KdbxKeyFileCredential.FromXml(xml));
            Assert.Equal(KdbxFailureKind.ResourceLimit, error.Kind);
        }
    }
}
