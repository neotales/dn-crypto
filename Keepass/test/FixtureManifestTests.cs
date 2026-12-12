using System.Security.Cryptography;
using System.Text.Json;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class FixtureManifestTests
    {
        [Fact]
        public void Manifest_references_existing_local_fixtures()
        {
            if (!File.Exists(FixturePath("kdbx/keepassxc-minimal.kdbx.base64")))
            {
                Assert.Skip("The base64 vault body is held.");
            }

            using var manifest = JsonDocument.Parse(File.ReadAllText(FixturePath("manifest.json")));
            var fixtures = manifest.RootElement.GetProperty("fixtures");

            Assert.NotEmpty(fixtures.EnumerateArray());
            foreach (var fixture in fixtures.EnumerateArray())
            {
                Assert.False(string.IsNullOrWhiteSpace(fixture.GetProperty("id").GetString()));
                Assert.False(string.IsNullOrWhiteSpace(fixture.GetProperty("license").GetString()));

                if (fixture.TryGetProperty("path", out var path))
                {
                    Assert.True(File.Exists(FixturePath(path.GetString()!)));

                    if (fixture.TryGetProperty("sha256", out var expectedHash))
                    {
                        var data = File.ReadAllBytes(FixturePath(path.GetString()!));
                        if (fixture.GetProperty("kind").GetString() == "kdbx-base64")
                        {
                            data = Convert.FromBase64String(System.Text.Encoding.UTF8.GetString(data));
                        }

                        var actualHash = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
                        Assert.Equal(expectedHash.GetString(), actualHash);
                    }
                }
            }
        }

        [Fact]
        public void KeePassXc_fixture_has_the_kdbx_signature()
        {
            if (!File.Exists(FixturePath("kdbx/keepassxc-minimal.kdbx.base64")))
            {
                Assert.Skip("The base64 vault body is held.");
            }

            var encoded = File.ReadAllText(FixturePath("kdbx/keepassxc-minimal.kdbx.base64"));
            var data = Convert.FromBase64String(encoded);
            Assert.Equal([0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5], data.AsSpan(0, 8).ToArray());
        }

        [Fact]
        public void Canonical_xml_fixtures_are_well_formed()
        {
            foreach (var path in Directory.EnumerateFiles(FixturePath("xml"), "*.xml"))
            {
                using var reader = XmlReader.Create(path, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit });
                while (reader.Read())
                {
                }
            }
        }

        private static string FixturePath(string path)
        {
            return Path.Combine(AppContext.BaseDirectory, "Fixtures", path);
        }
    }
}
