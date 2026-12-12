using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class P256TagAgeRecipientTests
    {
        private const string PinnedClassicRecipient =
            "age1tag1qwe0kafsjrar4txm6heqnhpfuggzr0gvznz7fvygxrlq90u5mq2pysxtw6h";

        private const string OtherClassicRecipient =
            "age1tag1qd3y9q2j0nvzdy4cz2knkusc4tzeyu8uqx3lpuu5ca2mw07a7kxmxqxa8zk";

        private const string ClassicTagLabel = "age-encryption.org/p256tag";
        private const string HybridTagLabel = "age-encryption.org/mlkem768p256tag";

        [Fact]
        public void Classic_Recipient_Parses_Encodes_And_Computes_The_Pinned_Tag()
        {
            var recipient = P256TagAgeRecipient.Parse(PinnedClassicRecipient);
            var (_, classicPublicKey) = Bech32.Decode(PinnedClassicRecipient);
            var encapsulatedKey = Enumerable.Range(0, 65)
                .Select(static value => (byte)value)
                .ToArray();

            Assert.Equal(PinnedClassicRecipient, recipient.PublicKey);
            Assert.IsType<P256TagAgeRecipient>(TagAgeRecipient.Parse(PinnedClassicRecipient));
            Assert.Equal("p256tag", recipient.Kind);
            Assert.Empty(recipient.Labels);
            Assert.False(recipient.PostQuantum);
            Assert.False(recipient.Hybrid);
            Assert.Equal("E2F0B2B8", Convert.ToHexString(recipient.Tag(encapsulatedKey)));
            Assert.Equal(
                ComputeExpectedTag(
                    encapsulatedKey,
                    classicPublicKey,
                    ClassicTagLabel),
                recipient.Tag(encapsulatedKey));
            Assert.Throws<ArgumentException>(() => recipient.Tag(new byte[64]));
        }

        [Fact]
        public void Classic_Tag_Differs_For_Different_Recipients()
        {
            var first = P256TagAgeRecipient.Parse(PinnedClassicRecipient);
            var second = P256TagAgeRecipient.Parse(OtherClassicRecipient);
            var encapsulatedKey = Enumerable.Range(0, 65)
                .Select(static value => (byte)value)
                .ToArray();

            Assert.NotEqual(first.Tag(encapsulatedKey), second.Tag(encapsulatedKey));
        }

        [Fact]
        public void Hybrid_Recipient_Parses_Encodes_And_Carries_PostQuantum_Label()
        {
            AgeTestCapabilities.RequireMlKem();
            var publicKey = CreateHybridPublicKey();
            var encoded = Bech32.Encode("age1tagpq", publicKey);
            var recipient = MlKem768P256TagAgeRecipient.Parse(encoded);
            var stanza = recipient.Wrap(RandomNumberGenerator.GetBytes(16))[0];
            var tag = AgeBase64.Decode(stanza.Args[0]);
            var encapsulatedKey = AgeBase64.Decode(stanza.Args[1]);

            Assert.Equal(encoded, recipient.PublicKey);
            Assert.StartsWith("age1tagpq1", recipient.PublicKey, StringComparison.Ordinal);
            Assert.Equal("mlkem768p256tag", recipient.Kind);
            Assert.Equal(["postquantum"], recipient.Labels);
            Assert.True(recipient.PostQuantum);
            Assert.True(recipient.Hybrid);
            Assert.Equal(4, tag.Length);
            Assert.Equal(1153, encapsulatedKey.Length);
            Assert.Equal(32, stanza.Body.Length);
            Assert.Equal(tag, recipient.Tag(encapsulatedKey));
            Assert.Equal(
                ComputeExpectedTag(
                    encapsulatedKey,
                    publicKey.AsSpan(1184),
                    HybridTagLabel),
                recipient.Tag(encapsulatedKey));
        }

        [Fact]
        public void Classic_Tag_And_X25519_Recipients_Can_Be_Encrypted_Together()
        {
            var classic = P256TagAgeRecipient.Parse(PinnedClassicRecipient);
            var x25519 = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream("classic tag and X25519"u8.ToArray()),
                encrypted,
                [classic, AgeRecipient.FromPublicKey(x25519.PublicKey)]);

            var header = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.Contains("-> p256tag ", header, StringComparison.Ordinal);
            Assert.Contains("-> X25519 ", header, StringComparison.Ordinal);
        }

        [Fact]
        public void Hybrid_Tag_And_X25519_Recipients_Are_Rejected_In_Either_Order()
        {
            AgeTestCapabilities.RequireMlKem();
            var hybrid = new MlKem768P256TagAgeRecipient(CreateHybridPublicKey());
            var x25519 = AgeKey.CreateX25519();
            var x25519Recipient = AgeRecipient.FromPublicKey(x25519.PublicKey);

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("mixed recipients"u8.ToArray()),
                new MemoryStream(),
                [hybrid, x25519Recipient]));
            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("mixed recipients"u8.ToArray()),
                new MemoryStream(),
                [x25519Recipient, hybrid]));
        }

        [Fact]
        public void Hybrid_Tag_And_Native_Hybrid_Recipients_Can_Be_Encrypted_Together()
        {
            AgeTestCapabilities.RequireMlKem();
            var hybrid = new MlKem768P256TagAgeRecipient(CreateHybridPublicKey());
            var nativeHybrid = MlKem768X25519AgeIdentity.Generate().Recipient();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream("hybrid recipients"u8.ToArray()),
                encrypted,
                [hybrid, nativeHybrid]);

            var header = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.Contains("-> mlkem768p256tag ", header, StringComparison.Ordinal);
            Assert.Contains("-> mlkem768x25519 ", header, StringComparison.Ordinal);
        }

        [Fact]
        public void Two_Classic_Tag_Recipients_Can_Be_Encrypted_Together()
        {
            var first = P256TagAgeRecipient.Parse(PinnedClassicRecipient);
            var second = P256TagAgeRecipient.Parse(OtherClassicRecipient);
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream("two classic tag recipients"u8.ToArray()),
                encrypted,
                [first, second]);

            var header = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.Equal(
                2,
                header.Split('\n').Count(line => line.StartsWith("-> ", StringComparison.Ordinal)));
            Assert.Contains("-> p256tag ", header, StringComparison.Ordinal);
        }

        [Fact]
        public void Tag_Labels_Are_Visible_For_Recipient_Level_Mixing_Checks()
        {
            AgeTestCapabilities.RequireMlKem();
            var classic = P256TagAgeRecipient.Parse(PinnedClassicRecipient);
            var hybrid = new MlKem768P256TagAgeRecipient(CreateHybridPublicKey());
            var nativeHybrid = MlKem768X25519AgeIdentity.Generate().Recipient();

            Assert.Empty(classic.Labels);
            Assert.Equal(["postquantum"], hybrid.Labels);
            Assert.Equal(["postquantum"], nativeHybrid.Labels);
        }

        [Fact]
        public void Classic_Leading_Zero_Coordinate_Is_Padded_And_Accepted()
        {
            var raw = Convert.FromHexString(
                "024fff2756920e6089d52fa3bec6d5570592ec37c22288f3e07c98ce504d4d60e3");
            var recipient = P256TagAgeRecipient.Parse(Bech32.Encode("age1tag", raw));
            var (_, decoded) = Bech32.Decode(recipient.PublicKey);

            Assert.Equal(raw, decoded);
        }

        [Fact]
        public void Malformed_Classic_Keys_Are_Rejected()
        {
            var shortKey = Bech32.Encode("age1tag", new byte[32]);
            var wrongPrefix = Bech32.Encode("age", new byte[33]);
            var invalidPoint = new byte[33];
            invalidPoint[0] = 0x02;
            invalidPoint.AsSpan(1).Fill(0xff);
            var invalidPointText = Bech32.Encode("age1tag", invalidPoint);

            Assert.Throws<FormatException>(
                () => P256TagAgeRecipient.Parse(shortKey));
            Assert.Throws<FormatException>(
                () => P256TagAgeRecipient.Parse(wrongPrefix));
            Assert.Throws<FormatException>(
                () => P256TagAgeRecipient.Parse(invalidPointText));
            Assert.Throws<ArgumentException>(
                () => new P256TagAgeRecipient(new byte[32]));
            Assert.Throws<ArgumentNullException>(
                () => P256TagAgeRecipient.Parse(null!));
        }

        [Fact]
        public void Malformed_Hybrid_Keys_Are_Rejected()
        {
            AgeTestCapabilities.RequireMlKem();
            var shortKey = Bech32.Encode("age1tagpq", new byte[1248]);
            var wrongPrefix = Bech32.Encode("age1pq", new byte[1249]);
            var publicKey = CreateHybridPublicKey();
            publicKey[1184] = 0x05;
            var invalidPoint = Bech32.Encode("age1tagpq", publicKey);

            Assert.Throws<FormatException>(
                () => MlKem768P256TagAgeRecipient.Parse(shortKey));
            Assert.Throws<FormatException>(
                () => MlKem768P256TagAgeRecipient.Parse(wrongPrefix));
            Assert.Throws<FormatException>(
                () => MlKem768P256TagAgeRecipient.Parse(invalidPoint));
            Assert.Throws<ArgumentException>(
                () => new MlKem768P256TagAgeRecipient(new byte[1248]));
        }

        private static byte[] ComputeExpectedTag(
            ReadOnlySpan<byte> encapsulatedKey,
            ReadOnlySpan<byte> recipientKey,
            string label)
        {
            var recipientHash = SHA256.HashData(recipientKey);
            var input = new byte[encapsulatedKey.Length + 4];
            try
            {
                encapsulatedKey.CopyTo(input);
                recipientHash.AsSpan(0, 4).CopyTo(input.AsSpan(encapsulatedKey.Length));
                using var hmac = new HMACSHA256(Encoding.ASCII.GetBytes(label));
                return hmac.ComputeHash(input)[..4];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recipientHash);
                CryptographicOperations.ZeroMemory(input);
            }
        }

        private static byte[] CreateHybridPublicKey()
        {
            var publicKey = new byte[1249];
            using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            mlKem.ExportEncapsulationKey(publicKey.AsSpan(0, 1184));
            using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            var parameters = p256.ExportParameters(false);
            publicKey[1184] = 0x04;
            parameters.Q.X!.CopyTo(publicKey.AsSpan(1185, 32));
            parameters.Q.Y!.CopyTo(publicKey.AsSpan(1217, 32));
            return publicKey;
        }
    }
}
