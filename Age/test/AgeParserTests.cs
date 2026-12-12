using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgeParserTests
    {
        private const int MaximumInputBytes = 16 * 1024 * 1024;

        private const string CliPublicKey =
            "age1kzh33t59ftcywhsxyk4kkyrd8c5x2ulqpw3w5wv5plstajf4g5aqt3ma9r";

        private const string CliSecretKey =
            "AGE-SECRET-KEY-1M0J706Z6QXT0A4ALWZ098Q5AFLTWXCVXLFT8VFYAG24MXX56CUSQQLCA3H";

        private const string CliEncryptedPayloadBase64 =
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB4QVZQeDY5YnVaNERmYnVNSDJ3bE9jMG4r" +
            "WGlyK0RXbEFHakVGYlJsbW53ClhRaUJzS0phTDJLMWFMallaam10N2RNd2x6cTE2Mk9ISGtET1JmbFYr" +
            "a1EKLS0tIFJhTkJpU0xyQ25xRGNhQW96R1YrSlhCanlYWG0vVmNNdVpGNnJPajQwUnMKWdqnjYaTQd" +
            "ZHJ4vU5m48rxY9m/feGXQbvDhfnEono6YNIU7YhHRZdIenn15m+nzufZTvLcPSVdRhYj1SGQosrskc";

        [Fact]
        public void ParseIdentities_IgnoresCommentsAndBlankLines()
        {
            var first = AgeKey.CreateX25519();
            var second = AgeKey.CreateX25519();
            var content =
                $"# identity file\r\n\r\n{first.PrivateKey}\r\n# another comment\n{second.PrivateKey}";

            var identities = AgeParser.ParseIdentities(CreateStream(content));

            Assert.Equal(2, identities.Count);
        }

        [Fact]
        public void ParseRecipients_IgnoresCommentsAndBlankLines()
        {
            var first = AgeKey.CreateX25519();
            var second = AgeKey.CreateX25519();
            var content =
                $"# recipient file\r\n\r\n{first.PublicKey}\r\n# another comment\n{second.PublicKey}";

            var recipients = AgeParser.ParseRecipients(CreateStream(content));

            Assert.Equal(2, recipients.Count);
        }

        [Fact]
        public void ParseIdentities_PreservesMixedNativeAndPqOrder()
        {
            AgeTestCapabilities.RequireMlKem();
            var x25519 = AgeKey.CreateX25519();
            var pq = MlKem768X25519AgeIdentity.Generate();
            var content =
                $"# mixed identities\r\n\r\n{x25519.PrivateKey}\r\n{pq.PrivateKey}\n";

            var identities = AgeParser.ParseIdentities(CreateStream(content));

            Assert.Equal(2, identities.Count);
            Assert.IsType<X25519AgeIdentity>(identities[0]);
            Assert.IsType<MlKem768X25519AgeIdentity>(identities[1]);
        }

        [Fact]
        public void ParseRecipients_PreservesMixedNativeAndPqOrder()
        {
            AgeTestCapabilities.RequireMlKem();
            var x25519 = AgeKey.CreateX25519();
            var pq = MlKem768X25519AgeIdentity.Generate();
            var content =
                $"# mixed recipients\r\n\r\n{x25519.PublicKey}\r\n{pq.PublicKey}\n";

            var recipients = AgeParser.ParseRecipients(CreateStream(content));

            Assert.Equal(2, recipients.Count);
            Assert.IsType<X25519AgeRecipient>(recipients[0]);
            Assert.IsType<MlKem768X25519AgeRecipient>(recipients[1]);
        }

        [Fact]
        public void ParseIdentities_ReportsMalformedLineWithoutSecret()
        {
            var secret = "AGE-SECRET-KEY-1" + new string('A', 80);
            var content = $"# comment\n{secret}\n";

            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseIdentities(CreateStream(content)));

            Assert.Contains("line 2", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, exception.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void ParseIdentities_ReportsMalformedPqLineWithoutSecret()
        {
            var secret = "AGE-SECRET-KEY-PQ-1" + new string('A', 80);
            var content = $"# comment\n{secret}\n";

            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseIdentities(CreateStream(content)));

            Assert.Contains("line 2", exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, exception.Message, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("AGE-SECRET-KEY-PQ-1not-a-key")]
        [InlineData("AGE-PLUGIN-test-not-a-key")]
        [InlineData("ssh-ed25519 not-a-key")]
        public void ParseIdentities_RejectsUnsupportedLines(string line)
        {
            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseIdentities(CreateStream($"# comment\n{line}")));

            Assert.Contains("line 2", exception.Message, StringComparison.Ordinal);
        }

        [Theory]
        [InlineData("age1pq1not-a-key")]
        [InlineData("age1tag1not-a-key")]
        [InlineData("age1plugin1not-a-key")]
        public void ParseRecipients_RejectsUnsupportedLines(string line)
        {
            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseRecipients(CreateStream($"# comment\n{line}")));

            Assert.Contains("line 2", exception.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void ParseIdentities_RejectsOversizedInput()
        {
            var input = new byte[MaximumInputBytes + 1];
            Array.Fill(input, (byte)'x');

            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseIdentities(new MemoryStream(input)));

            Assert.Contains("too long", exception.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void ParseRecipients_RejectsNonUtf8Input()
        {
            var input = new byte[] { (byte)'#', (byte)' ', 0xff };

            var exception = Assert.Throws<FormatException>(() =>
                AgeParser.ParseRecipients(new MemoryStream(input)));

            Assert.Contains("UTF-8", exception.Message, StringComparison.Ordinal);
        }

        [Fact]
        public void ParseIdentities_RejectsEmptyAndCommentOnlyInput()
        {
            Assert.Throws<FormatException>(() => AgeParser.ParseIdentities(Stream.Null));
            Assert.Throws<FormatException>(() =>
                AgeParser.ParseIdentities(CreateStream("# comments only\n\n")));
        }

        [Fact]
        public void ParseRecipients_RejectsEmptyInput()
        {
            Assert.Throws<FormatException>(() => AgeParser.ParseRecipients(Stream.Null));
        }

        [Fact]
        public void ParsedKeys_RoundTripThroughAgeFile()
        {
            var key = AgeKey.CreateX25519();
            var identities = AgeParser.ParseIdentities(
                CreateStream($"\n# identity file\n{key.PrivateKey}\n"));
            var recipients = AgeParser.ParseRecipients(
                CreateStream($"# recipient file\r\n\r\n{key.PublicKey}\r\n"));
            var plaintext = "parsed key payload"u8.ToArray();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(new MemoryStream(plaintext), encrypted, recipients);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, identities);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void ParsedIdentity_DecryptsAgeCliFile()
        {
            var identities = AgeParser.ParseIdentities(
                CreateStream($"# created by age-keygen\n{CliSecretKey}\n"));
            var recipients = AgeParser.ParseRecipients(
                CreateStream($"# created by age-keygen -y\n{CliPublicKey}\n"));
            using var encrypted = new MemoryStream(
                Convert.FromBase64String(CliEncryptedPayloadBase64));
            using var output = new MemoryStream();

            AgeFile.Decrypt(encrypted, output, identities);

            Assert.Single(recipients);
            Assert.Equal("value from age cli generated keys\n"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void ParsedMixedKeys_AreRejectedByAgeFile()
        {
            AgeTestCapabilities.RequireMlKem();
            var x25519 = AgeKey.CreateX25519();
            var pq = MlKem768X25519AgeIdentity.Generate();
            var recipients = AgeParser.ParseRecipients(
                CreateStream($"{x25519.PublicKey}\n{pq.PublicKey}\n"));
            var plaintext = "parsed mixed key payload"u8.ToArray();

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream(plaintext),
                new MemoryStream(),
                recipients));
        }

        private static MemoryStream CreateStream(string content)
        {
            return new MemoryStream(Encoding.UTF8.GetBytes(content));
        }
    }
}
