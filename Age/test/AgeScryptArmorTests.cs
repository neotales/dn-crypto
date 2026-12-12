using System.Globalization;
using System.Text;

namespace Neotales.Age.Tests
{

    public class AgeScryptArmorTests
    {
        [Fact]
        public void Encrypt_Decrypt_RoundTrips_With_Passphrase()
        {
            var plaintext = "passphrase payload"u8.ToArray();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPassphrase("correct horse", workFactor: 4)]);

            encrypted.Position = 0;
            var header = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.Contains("-> scrypt ", header, StringComparison.Ordinal);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPassphrase("correct horse")]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Encrypt_Rejects_Scrypt_Mixed_With_Other_Recipients()
        {
            var key = AgeKey.CreateX25519();
            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("x"u8.ToArray()),
                new MemoryStream(),
                [
                    AgeRecipient.FromPassphrase("pw", workFactor: 4),
                    AgeRecipient.FromPublicKey(key.PublicKey),
                ]));
        }

        [Fact]
        public void Passphrase_Identity_Rejects_Mixed_Scrypt_When_Unwrapping_Directly()
        {
            var passphrase = "pw";
            var fileKey = new byte[16];
            List<Stanza> stanzas =
            [
                .. AgeRecipient.FromPassphrase(passphrase, workFactor: 4).Wrap(fileKey),
                new Stanza(
                    "grease",
                    [],
                    []),
            ];
            var identity = AgeIdentity.FromPassphrase(passphrase);

            Assert.Throws<AgeException>(() => identity.Unwrap(stanzas));
        }

        [Fact]
        public void Decrypt_Rejects_Wrong_Passphrase()
        {
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("x"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPassphrase("right", workFactor: 4)]);
            encrypted.Position = 0;

            Assert.Throws<AgeNoIdentityMatchException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [AgeIdentity.FromPassphrase("wrong")]));
        }

        [Fact]
        public void Passphrase_Factories_Reject_Empty_Strings()
        {
            Assert.Throws<ArgumentException>(() => AgeRecipient.FromPassphrase(string.Empty));
            Assert.Throws<ArgumentException>(() => AgeIdentity.FromPassphrase(string.Empty));
        }

        [Fact]
        public void Passphrase_Factories_Reject_Invalid_Work_Factors()
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => AgeRecipient.FromPassphrase("pw", workFactor: 0));
            Assert.Throws<ArgumentOutOfRangeException>(
                () => AgeRecipient.FromPassphrase("pw", workFactor: 31));
            Assert.Throws<ArgumentOutOfRangeException>(
                () => AgeIdentity.FromPassphrase("pw", maxWorkFactor: 0));
            Assert.Throws<ArgumentOutOfRangeException>(
                () => AgeIdentity.FromPassphrase("pw", maxWorkFactor: 31));
        }

        [Fact]
        public void Passphrase_Identity_Allows_Explicit_Max_Work_Factor_Of_30()
        {
            var identity = AgeIdentity.FromPassphrase("pw", maxWorkFactor: 30);

            Assert.Equal("scrypt", identity.Kind);
        }

        [Fact]
        public void Passphrase_Unicode_RoundTrips()
        {
            var passphrase = "pässphrase 🔐";
            var plaintext = "non-empty UTF-8 passphrase payload"u8.ToArray();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPassphrase(passphrase, workFactor: 4)]);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPassphrase(passphrase)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Theory]
        [InlineData(18)]
        [InlineData(19)]
        [InlineData(22)]
        public void Passphrase_Factories_Accept_Supported_Work_Factors(int workFactor)
        {
            var recipient = AgeRecipient.FromPassphrase("pw", workFactor: workFactor);
            var identity = AgeIdentity.FromPassphrase("pw", maxWorkFactor: workFactor);

            Assert.Equal("scrypt", recipient.Kind);
            Assert.Equal("scrypt", identity.Kind);
        }

        [Theory]
        [InlineData(19)]
        [InlineData(22)]
        public void Scrypt_Stanzas_Use_Canonical_Work_Factors(int workFactor)
        {
            var stanza = new Stanza(
                ScryptAge.Type,
                [
                    AgeBase64.Encode(new byte[ScryptAge.SaltLength]),
                    workFactor.ToString(CultureInfo.InvariantCulture),
                ],
                new byte[ScryptAge.WrappedKeyLength]);

            Assert.True(ScryptAge.TryParseWorkFactor(stanza.Args[1], out var parsed));
            Assert.Equal(workFactor, parsed);
        }

        [Theory]
        [InlineData("0")]
        [InlineData("00")]
        [InlineData("018")]
        [InlineData("31")]
        [InlineData("+18")]
        [InlineData("-18")]
        [InlineData(" 18")]
        [InlineData("18 ")]
        [InlineData("1a")]
        [InlineData("")]
        public void Scrypt_Work_Factor_Text_Rejects_NonCanonical_Values(string value)
        {
            Assert.False(ScryptAge.TryParseWorkFactor(value, 30, out _));
        }

        [Theory]
        [InlineData("1", 1)]
        [InlineData("19", 19)]
        [InlineData("22", 22)]
        [InlineData("30", 30)]
        public void Scrypt_Work_Factor_Text_Accepts_Canonical_Values(
            string value,
            int expected)
        {
            Assert.True(ScryptAge.TryParseWorkFactor(value, 30, out var actual));
            Assert.Equal(expected, actual);
        }

        [Fact]
        public void Scrypt_Work_Factor_Default_Stops_At_22()
        {
            Assert.False(ScryptAge.TryParseWorkFactor(
                "23",
                ScryptAge.DefaultMaxWorkFactor,
                out _));
        }

        [Fact]
        public void Armor_RoundTrips_Through_Encrypt_And_Decrypt()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = Encoding.UTF8.GetBytes(new string('z', 200));
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)],
                armored: true);

            var text = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.StartsWith(AgeArmor.Begin, text, StringComparison.Ordinal);
            Assert.Contains("\n" + AgeArmor.End + "\n", text, StringComparison.Ordinal);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Armor_Decode_Rejects_Long_Body_Lines()
        {
            var binary = AgeArmor.Encode("age-encryption.org/v1\n"u8.ToArray());
            var lines = binary.Split('\n');
            lines[1] = new string('A', 65);
            var tampered = string.Join('\n', lines) + "\n";

            Assert.Throws<FormatException>(() => AgeArmor.Decode(tampered));
        }
    }
}
