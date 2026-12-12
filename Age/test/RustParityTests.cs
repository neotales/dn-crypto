using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

using Neotales.Crypto;

namespace Neotales.Age.Tests
{
    public class RustParityTests
    {
        public static TheoryData<string, int, bool> Cases
        {
            get
            {
                var cases = new TheoryData<string, int, bool>();
                foreach (var kind in new[] { "x25519", "hybrid", "scrypt", "ssh-ed25519" })
                {
                    foreach (var size in new[] { 0, 1, 65535, 65536, 65537, 200000 })
                    {
                        cases.Add(kind, size, false);
                        if ((kind == "x25519" || kind == "hybrid") && size <= 1)
                            cases.Add(kind, size, true);
                    }
                }

                return cases;
            }
        }

        [Theory]
        [MemberData(nameof(Cases))]
        public void Rust_Fixtures_Decrypt_Buffered_And_Streaming(string kind, int size, bool armored)
        {
            if (kind == "hybrid")
                AgeTestCapabilities.RequireMlKem();
            var directory = Path.Combine(AppContext.BaseDirectory, "Fixtures", "age-parity");
            var name = $"{kind}-{size}.{(armored ? "asc" : "age")}";
            using var manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(directory, "manifest.json")));
            var entry = manifest.RootElement.GetProperty("fixtures").EnumerateArray()
                .Single(item => item.GetProperty("file").GetString() == name);
            Assert.Equal(kind, entry.GetProperty("stanza").GetString());
            Assert.Equal(size, entry.GetProperty("size").GetInt32());
            Assert.Equal(armored, entry.GetProperty("armor").GetBoolean());
            var expected = Enumerable.Range(0, size).Select(i => (byte)((i * 37 + 11) % 256)).ToArray();
            Assert.Equal(entry.GetProperty("sha256").GetString(), Convert.ToHexStringLower(SHA256.HashData(expected)));
            var ciphertext = File.ReadAllBytes(Path.Combine(directory, name));
            Assert.Equal(armored, Encoding.ASCII.GetString(ciphertext.AsSpan(0, Math.Min(ciphertext.Length, 15))).StartsWith("-----BEGIN AGE", StringComparison.Ordinal));
            using var identity = Identity(kind);
            using var input = new MemoryStream(ciphertext);
            using var output = new MemoryStream();
            AgeFile.Decrypt(input, output, [identity]);
            Assert.Equal(expected, output.ToArray());
            using var streamInput = new MemoryStream(ciphertext);
            using var reader = AgeFile.DecryptReader(streamInput, [identity]);
            using var streaming = new MemoryStream();
            reader.CopyTo(streaming);
            Assert.Equal(expected, streaming.ToArray());
        }

        private static AgeIdentity Identity(string kind)
        {
            // These fixed byte patterns are public synthetic fixture inputs, never real keys.
            if (kind == "x25519")
                return new X25519AgeIdentity(Enumerable.Repeat((byte)0x11, 32).ToArray());
            if (kind == "hybrid")
                return new MlKem768X25519AgeIdentity(Enumerable.Repeat((byte)0x22, 32).ToArray());
            if (kind == "scrypt")
                return AgeIdentity.FromPassphrase("synthetic-age-parity-passphrase");
            var seed = Enumerable.Repeat((byte)0x33, 32).ToArray();
            var publicKey = new byte[32];
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            var wire = new byte[51];
            BinaryPrimitives.WriteInt32BigEndian(wire, 11);
            Encoding.ASCII.GetBytes("ssh-ed25519").CopyTo(wire, 4);
            BinaryPrimitives.WriteInt32BigEndian(wire.AsSpan(15), 32);
            publicKey.CopyTo(wire, 19);
            return new SshEd25519AgeIdentity(seed, publicKey, wire);
        }
    }
}
