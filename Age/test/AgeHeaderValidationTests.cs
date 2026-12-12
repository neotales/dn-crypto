using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgeHeaderValidationTests
    {
        [Fact]
        public void Decrypt_RejectsMalformedStanzaSeparators()
        {
            var fixture = CreateFixture();
            var invalidLines = new[]
            {
                "->unknown argument",
                "-> unknown  argument",
                "-> unknown\targument",
                "-> unknown argument ",
            };

            foreach (var invalidLine in invalidLines)
            {
                var encrypted = ReplaceOpeningLine(fixture, "-> unknown ", invalidLine);
                AssertRejected(encrypted, fixture);
            }
        }

        [Fact]
        public void Decrypt_RejectsNonPrintableAndNonAsciiArguments()
        {
            var fixture = CreateFixture();
            var control = ReplaceOpeningLine(
                fixture,
                "-> unknown ",
                "-> unknown \u0001");
            AssertRejected(control, fixture);

            var nonAscii = ReplaceArgumentWithByte(fixture, 0xe9);
            AssertRejected(nonAscii, fixture);
        }

        [Theory]
        [InlineData(65)]
        [InlineData(68)]
        public void Decrypt_RejectsBodyLinesThatDecodePastFortyEightBytes(int lineLength)
        {
            var fixture = CreateFixture();
            var encrypted = ReplaceUnknownBodyLine(fixture, new string('A', lineLength));

            AssertRejected(encrypted, fixture);
        }

        [Fact]
        public void Decrypt_RejectsMalformedFooterAndEmptyRecipientList()
        {
            var fixture = CreateFixture();
            var parts = Split(fixture.Bytes);
            var malformedFooters = new[]
            {
                parts.FooterArgument,
                "  " + parts.FooterArgument,
                " " + parts.FooterArgument + " extra",
                " " + new string('A', 42),
            };

            foreach (var footer in malformedFooters)
            {
                var encrypted = Rebuild(fixture.FileKey, parts.Prefix, footer, parts.Payload);
                AssertRejected(encrypted, fixture);
            }

            var emptyHeader = Rebuild(
                fixture.FileKey,
                "age-encryption.org/v1\n---",
                null,
                parts.Payload);
            using var input = new MemoryStream(emptyHeader);
            using var output = new MemoryStream();
            var exception = Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                input,
                output,
                [fixture.Identity]));

            Assert.Equal("The age header has no recipient stanzas.", exception.Message);
        }

        [Fact]
        public void Decrypt_AcceptsValidUnknownStanzaBesideMatchingRecipient()
        {
            var fixture = CreateFixture();

            using var input = new MemoryStream(fixture.Bytes);
            using var output = new MemoryStream();
            AgeFile.Decrypt(input, output, [fixture.Identity]);

            Assert.Equal("validation"u8.ToArray(), output.ToArray());
        }

        private static TestFile CreateFixture()
        {
            var key = AgeKey.CreateX25519();
            var recordingRecipient = new RecordingRecipient(
                AgeRecipient.FromPublicKey(key.PublicKey));
            var recipients = new AgeRecipient[]
            {
                new StaticRecipient("unknown", ["argument"], new byte[16]),
                recordingRecipient,
            };
            using var input = new MemoryStream("validation"u8.ToArray());
            using var output = new MemoryStream();
            AgeFile.Encrypt(input, output, recipients);

            return new TestFile(
                output.ToArray(),
                recordingRecipient.FileKey,
                AgeIdentity.FromPrivateKey(key.PrivateKey));
        }

        private static byte[] ReplaceOpeningLine(TestFile fixture, string prefix, string replacement)
        {
            var parts = Split(fixture.Bytes);
            var lines = parts.Prefix.Split('\n');
            var index = Array.FindIndex(
                lines,
                line => line.StartsWith(prefix, StringComparison.Ordinal));
            if (index < 0)
                throw new InvalidOperationException("The test stanza was not found.");

            lines[index] = replacement;
            return Rebuild(
                fixture.FileKey,
                string.Join("\n", lines),
                null,
                parts.Payload);
        }

        private static byte[] ReplaceUnknownBodyLine(TestFile fixture, string replacement)
        {
            var parts = Split(fixture.Bytes);
            var lines = parts.Prefix.Split('\n');
            var opening = Array.FindIndex(
                lines,
                line => line.StartsWith("-> unknown ", StringComparison.Ordinal));
            if (opening < 0)
                throw new InvalidOperationException("The test stanza was not found.");

            lines[opening + 1] = replacement;
            return Rebuild(
                fixture.FileKey,
                string.Join("\n", lines),
                null,
                parts.Payload);
        }

        private static byte[] ReplaceArgumentWithByte(TestFile fixture, byte replacement)
        {
            var encrypted = fixture.Bytes.ToArray();
            var marker = Encoding.ASCII.GetBytes("-> unknown argument");
            var markerIndex = Find(encrypted, marker);
            encrypted[markerIndex + marker.Length - 1] = replacement;
            return encrypted;
        }

        private static HeaderParts Split(byte[] encrypted)
        {
            var text = Encoding.ASCII.GetString(encrypted);
            var footer = text.IndexOf("--- ", StringComparison.Ordinal);
            if (footer < 0)
                throw new InvalidOperationException("The encrypted header marker is missing.");

            var end = text.IndexOf('\n', footer);
            return end < 0
                ? throw new InvalidOperationException("The encrypted header is truncated.")
                : new HeaderParts(
                text[..(footer + 3)],
                text[(footer + 4)..end],
                encrypted.AsSpan(end + 1).ToArray());
        }

        private static byte[] Rebuild(
            byte[] fileKey,
            string prefix,
            string? footer,
            byte[] payload)
        {
            var macKey = CryptoPrimitives.Hkdf(fileKey, [], "header");
            try
            {
                using var hmac = new HMACSHA256(macKey);
                var mac = hmac.ComputeHash(Encoding.ASCII.GetBytes(prefix));
                var footerLine = footer ?? " " + AgeBase64.Encode(mac);
                var header = prefix + footerLine + "\n";
                var headerBytes = Encoding.ASCII.GetBytes(header);
                var result = new byte[headerBytes.Length + payload.Length];
                headerBytes.CopyTo(result, 0);
                payload.CopyTo(result, headerBytes.Length);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(macKey);
            }
        }

        private static int Find(byte[] source, byte[] value)
        {
            for (var offset = 0; offset <= source.Length - value.Length; offset++)
            {
                if (source.AsSpan(offset, value.Length).SequenceEqual(value))
                    return offset;
            }

            throw new InvalidOperationException("The test marker was not found.");
        }

        private static void AssertRejected(byte[] encrypted, TestFile fixture)
        {
            using var input = new MemoryStream(encrypted);
            using var output = new MemoryStream();
            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                input,
                output,
                [fixture.Identity]));
        }

        private sealed record TestFile(byte[] Bytes, byte[] FileKey, AgeIdentity Identity);

        private sealed record HeaderParts(string Prefix, string FooterArgument, byte[] Payload);

        private sealed class StaticRecipient : AgeRecipient
        {
            private readonly Stanza stanza;

            public StaticRecipient(string type, string[] args, byte[] body)
            {
                this.stanza = new Stanza(type, args, body);
            }

            public override string Kind => this.stanza.Type;

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                return [this.stanza];
            }
        }

        private sealed class RecordingRecipient : AgeRecipient
        {
            private readonly AgeRecipient inner;

            public RecordingRecipient(AgeRecipient inner)
            {
                this.inner = inner;
            }

            public byte[] FileKey { get; private set; } = [];

            public override string Kind => this.inner.Kind;

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                this.FileKey = [.. fileKey];
                return this.inner.Wrap(fileKey);
            }
        }
    }
}
