using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class MlKem768X25519AgeTests
    {
        [Fact]
        public void Pinned_Hpke_XWing_Seed_Produces_The_Vector_Public_Key()
        {
            Assert.Skip("The vector file is held until the vector is cleared.");

            var vector = ReadVector();
            var identity = MlKem768X25519AgeIdentity.Parse(vector["identity"]);
            var (hrp, publicKey) = Bech32.Decode(identity.PublicKey);

            Assert.Equal("age1pq", hrp);
            Assert.Equal(1216, publicKey.Length);
            Assert.Equal(vector["identity"], identity.PrivateKey);
            Assert.Equal(
                vector["public_key_sha3"],
                Convert.ToHexString(SHA3_256.HashData(publicKey)).ToLowerInvariant());
        }

        [Fact]
        public void Pinned_Hpke_XWing_Encapsulation_Opens_With_The_Base_Mode()
        {
            Assert.Skip("The vector file is held until the vector is cleared.");

            var vector = ReadVector();
            var identity = MlKem768X25519AgeIdentity.Parse(vector["identity"]);
            var encapsulatedKey = Convert.FromHexString(vector["encapsulated_key"]);
            var body = Convert.FromHexString(vector["file_key"]);
            var fileKey = identity.Unwrap(
            [
                new Stanza(
                    "mlkem768x25519",
                    [AgeBase64.Encode(encapsulatedKey)],
                    body),
            ]);

            Assert.Equal(
                Enumerable.Range(0, 16).Select(static value => (byte)value),
                fileKey);
        }

        [Fact]
        public void Generate_And_Parse_Use_The_XWing_Seed_And_Canonical_Encodings()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var parsed = MlKem768X25519AgeIdentity.Parse(identity.PrivateKey);
            var (identityHrp, seed) = Bech32.Decode(identity.PrivateKey);
            var (publicHrp, publicKey) = Bech32.Decode(identity.PublicKey);

            Assert.StartsWith("AGE-SECRET-KEY-PQ-1", identity.PrivateKey);
            Assert.StartsWith("age1pq1", identity.PublicKey);
            Assert.Equal("age-secret-key-pq-", identityHrp);
            Assert.Equal(32, seed.Length);
            Assert.Equal("age1pq", publicHrp);
            Assert.Equal(1216, publicKey.Length);
            Assert.Equal(identity.PublicKey, parsed.PublicKey);
            Assert.Equal(["postquantum"], identity.Recipient().Labels);
        }

        [Fact]
        public void Encrypt_And_Decrypt_RoundTrip()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var plaintext = new byte[100_003];
            RandomNumberGenerator.Fill(plaintext);
            Assert.NotEqual(0, plaintext.Length % (64 * 1024));
            using var input = new MemoryStream(plaintext);
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(input, encrypted, [identity.Recipient()]);

            var header = Encoding.ASCII.GetString(encrypted.ToArray());
            Assert.Contains("-> mlkem768x25519 ", header, StringComparison.Ordinal);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [identity]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Two_Hybrid_Recipients_Share_A_File_And_Either_Identity_Opens_It()
        {
            AgeTestCapabilities.RequireMlKem();
            var first = MlKem768X25519AgeIdentity.Generate();
            var second = MlKem768X25519AgeIdentity.Generate();
            var plaintext = "two post-quantum recipients\n"u8.ToArray();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [first.Recipient(), second.Recipient()]);

            encrypted.Position = 0;
            using var firstOutput = new MemoryStream();
            AgeFile.Decrypt(encrypted, firstOutput, [first]);
            encrypted.Position = 0;
            using var secondOutput = new MemoryStream();
            AgeFile.Decrypt(encrypted, secondOutput, [second]);

            Assert.Equal(plaintext, firstOutput.ToArray());
            Assert.Equal(plaintext, secondOutput.ToArray());
        }

        [Fact]
        public void Encrypt_Rejects_Hybrid_Then_X25519_Recipients()
        {
            AgeTestCapabilities.RequireMlKem();
            var hybrid = MlKem768X25519AgeIdentity.Generate();
            var classic = AgeKey.CreateX25519();

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("mixed recipients"u8.ToArray()),
                new MemoryStream(),
                [hybrid.Recipient(), AgeRecipient.FromPublicKey(classic.PublicKey)]));
        }

        [Fact]
        public void Encrypt_Rejects_X25519_Then_Hybrid_Recipients()
        {
            AgeTestCapabilities.RequireMlKem();
            var classic = AgeKey.CreateX25519();
            var hybrid = MlKem768X25519AgeIdentity.Generate();

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("mixed recipients"u8.ToArray()),
                new MemoryStream(),
                [AgeRecipient.FromPublicKey(classic.PublicKey), hybrid.Recipient()]));
        }

        [Fact]
        public void Malformed_Keys_Are_Rejected()
        {
            var shortPublic = Bech32.Encode("age1pq", new byte[1215]);
            var wrongPublicHrp = Bech32.Encode("age", new byte[1216]);
            var shortIdentity = Bech32.Encode("AGE-SECRET-KEY-PQ-", new byte[31]);
            var wrongIdentityHrp = Bech32.Encode("AGE-SECRET-KEY-", new byte[32]);

            Assert.Throws<FormatException>(
                () => MlKem768X25519AgeRecipient.Parse(shortPublic));
            Assert.Throws<FormatException>(
                () => MlKem768X25519AgeRecipient.Parse(wrongPublicHrp));
            Assert.Throws<FormatException>(
                () => MlKem768X25519AgeIdentity.Parse(shortIdentity));
            Assert.Throws<FormatException>(
                () => MlKem768X25519AgeIdentity.Parse(wrongIdentityHrp));
        }

        [Fact]
        public void Formatting_does_not_include_the_private_key()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();

            var formatted = identity.ToString();

            Assert.DoesNotContain(identity.PrivateKey, formatted, StringComparison.Ordinal);
            Assert.DoesNotContain("AGE-SECRET-KEY", formatted, StringComparison.Ordinal);
        }

        [Fact]
        public void Key_formatting_does_not_include_the_private_key()
        {
            AgeTestCapabilities.RequireMlKem();
            var key = MlKem768X25519AgeKey.Create();

            var formatted = key.ToString();

            Assert.DoesNotContain(key.PrivateKey, formatted, StringComparison.Ordinal);
            Assert.DoesNotContain("AGE-SECRET-KEY", formatted, StringComparison.Ordinal);
            Assert.Contains(key.PublicKey, formatted, StringComparison.Ordinal);
        }

        [Fact]
        public void Malformed_Matching_Stanza_Arguments_Are_Fatal()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var wrongCount = new Stanza("mlkem768x25519", [], new byte[32]);
            var badBase64 = new Stanza("mlkem768x25519", ["not base64!"], new byte[32]);

            Assert.Throws<AgeException>(() => identity.Unwrap([wrongCount]));
            Assert.Throws<AgeException>(() => identity.Unwrap([badBase64]));
        }

        [Fact]
        public void Wrong_Ciphertext_Or_Encapsulated_Key_Size_Is_Fatal()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var encapsulatedKey = new byte[HpkeXWing.EncapsulatedKeyLength];
            var shortBody = new Stanza(
                "mlkem768x25519",
                [AgeBase64.Encode(encapsulatedKey)],
                new byte[HpkeXWing.WrappedFileKeyLength - 1]);
            var shortEncapsulatedKey = new Stanza(
                "mlkem768x25519",
                [AgeBase64.Encode(new byte[HpkeXWing.EncapsulatedKeyLength - 1])],
                new byte[HpkeXWing.WrappedFileKeyLength]);

            Assert.Throws<AgeException>(() => identity.Unwrap([shortBody]));
            Assert.Throws<AgeException>(() => identity.Unwrap([shortEncapsulatedKey]));
        }

        /// <summary>
        /// Reads the pinned X-Wing known answer.
        /// </summary>
        /// <remarks>
        /// The tests that use this helper are skipped while the vector file is held.
        /// </remarks>
        /// <returns>The vector's fields, keyed by name.</returns>
        private static Dictionary<string, string> ReadVector()
        {
            var path = Path.Combine(AppContext.BaseDirectory, "vectors", "hpke-xwing-seed-0.txt");
            return File.ReadAllLines(path)
                .Where(static line => line.Contains('=', StringComparison.Ordinal))
                .Select(static line => line.Split('=', 2))
                .ToDictionary(static parts => parts[0], static parts => parts[1]);
        }

        [Fact]
        public void Wrong_Key_Is_An_Incorrect_Identity()
        {
            AgeTestCapabilities.RequireMlKem();
            var recipient = MlKem768X25519AgeIdentity.Generate();
            var stranger = MlKem768X25519AgeIdentity.Generate();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("wrong key\n"u8.ToArray()),
                encrypted,
                [recipient.Recipient()]);
            encrypted.Position = 0;

            Assert.Throws<AgeNoIdentityMatchException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [stranger]));
        }

        [Fact]
        public void Incorrect_Identity_Does_Not_Stop_A_Later_Matching_Stanza()
        {
            AgeTestCapabilities.RequireMlKem();
            var recipient = MlKem768X25519AgeIdentity.Generate();
            var stranger = MlKem768X25519AgeIdentity.Generate();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("continue after rejection\n"u8.ToArray()),
                encrypted,
                [recipient.Recipient(), stranger.Recipient()]);
            encrypted.Position = 0;
            using var output = new MemoryStream();

            AgeFile.Decrypt(encrypted, output, [stranger, recipient]);

            Assert.Equal("continue after rejection\n"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void All_Zero_X25519_Encapsulation_Is_Rejected()
        {
            AgeTestCapabilities.RequireMlKem();
            var identity = MlKem768X25519AgeIdentity.Generate();
            var stanza = identity.Recipient().Wrap(new byte[16])[0];
            var encapsulatedKey = new byte[HpkeXWing.EncapsulatedKeyLength];
            encapsulatedKey.AsSpan(HpkeXWing.MlKemCiphertextLength).Clear();

            var malformed = new Stanza(
                stanza.Type,
                [AgeBase64.Encode(encapsulatedKey)],
                stanza.Body);

            Assert.Throws<AgeException>(() => identity.Unwrap([malformed]));
        }
    }
}
