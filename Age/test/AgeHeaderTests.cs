using System.Globalization;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgeHeaderTests
    {
        private const int DefaultHeaderLimit = 2 * (1024 * 1024);
        private const int LargeHeaderLineSize = (64 * 1024) + 1;

        [Fact]
        public void Decrypt_AcceptsThirtyThreeRecipientsByDefault()
        {
            var key = AgeKey.CreateX25519();
            var recipients = Enumerable.Repeat<AgeRecipient>(
                AgeRecipient.FromPublicKey(key.PublicKey),
                33).ToArray();
            var encrypted = Encrypt(recipients);
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                AgeFile.Decrypt(input, output, [identity]);
            }

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                    input,
                    output,
                    [identity],
                    new AgeReadOptions { MaxStanzas = 32 }));
            }
        }

        [Fact]
        public void Decrypt_AcceptsLargeHeaderAndOneHundredTwentyEightArguments()
        {
            var key = AgeKey.CreateX25519();
            var arguments = Enumerable.Range(0, 128)
                .Select(index => new string((char)('a' + (index % 26)), 512))
                .ToArray();
            var recipients = new AgeRecipient[]
            {
                new StaticRecipient("large", arguments, new byte[16 * 1024]),
                AgeRecipient.FromPublicKey(key.PublicKey),
            };
            var encrypted = Encrypt(recipients);
            var headerLength = GetHeaderLength(encrypted);
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);

            Assert.InRange(headerLength, LargeHeaderLineSize, DefaultHeaderLimit);

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                AgeFile.Decrypt(input, output, [identity]);
            }

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                    input,
                    output,
                    [identity],
                    new AgeReadOptions { MaxStanzaArguments = 127 }));
            }
        }

        [Fact]
        public void Decrypt_CountsMacLineInHeaderLimit()
        {
            var key = AgeKey.CreateX25519();
            var encrypted = Encrypt([AgeRecipient.FromPublicKey(key.PublicKey)]);
            var headerLength = GetHeaderLength(encrypted);
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                AgeFile.Decrypt(
                    input,
                    output,
                    [identity],
                    new AgeReadOptions { MaxHeaderBytes = headerLength });
            }

            using (var input = new MemoryStream(encrypted))
            using (var output = new MemoryStream())
            {
                Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                    input,
                    output,
                    [identity],
                    new AgeReadOptions { MaxHeaderBytes = headerLength - 1 }));
            }
        }

        [Fact]
        public void Encrypt_RejectsStanzaArgumentCountAboveDefaultLimit()
        {
            var arguments = Enumerable.Range(0, 129)
                .Select(index => index.ToString(CultureInfo.InvariantCulture))
                .ToArray();
            var recipient = new StaticRecipient("too-many-arguments", arguments, []);

            Assert.Throws<ArgumentException>(() => Encrypt([recipient]));
        }

        private static byte[] Encrypt(IReadOnlyList<AgeRecipient> recipients)
        {
            using var input = new MemoryStream("header test"u8.ToArray());
            using var output = new MemoryStream();
            AgeFile.Encrypt(input, output, recipients);
            return output.ToArray();
        }

        private static int GetHeaderLength(byte[] encrypted)
        {
            var text = Encoding.ASCII.GetString(encrypted);
            var footer = text.IndexOf("\n--- ", StringComparison.Ordinal);
            if (footer < 0)
                throw new InvalidOperationException("The encrypted header marker is missing.");

            var end = text.IndexOf('\n', footer + 1);
            return end < 0 ? throw new InvalidOperationException("The encrypted header is truncated.") : end + 1;
        }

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
    }
}
