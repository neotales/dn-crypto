namespace Neotales.Age.Tests
{

    public sealed class AgeExtensionTests
    {
        [Fact]
        public void External_Recipient_And_Identity_RoundTrip_Multiple_Stanzas()
        {
            var recipient = new ExtensionRecipient();
            var identity = new ExtensionIdentity();
            var plaintext = "external extension"u8.ToArray();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(new MemoryStream(plaintext), encrypted, [recipient]);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [identity]);

            Assert.Equal(plaintext, output.ToArray());
            Assert.Equal(["extension", "grease"], identity.SeenTypes);
        }

        [Fact]
        public void Equal_Labels_Are_Order_Independent()
        {
            var first = new ExtensionRecipient(["one", "two"]);
            var second = new ExtensionRecipient(["two", "one"]);
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream("equal labels"u8.ToArray()),
                encrypted,
                [first, second]);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [new ExtensionIdentity()]);
            Assert.Equal("equal labels"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void Empty_Labels_Match()
        {
            var first = new ExtensionRecipient();
            var second = new ExtensionRecipient();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(
                new MemoryStream("empty labels"u8.ToArray()),
                encrypted,
                [first, second]);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [new ExtensionIdentity()]);
            Assert.Equal("empty labels"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void Unequal_Labels_Are_Rejected()
        {
            var first = new ExtensionRecipient(["one"]);
            var second = new ExtensionRecipient(["two"]);

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("unequal labels"u8.ToArray()),
                new MemoryStream(),
                [first, second]));
        }

        [Fact]
        public void Scrypt_Cannot_Be_Mixed_With_An_Extension_Recipient()
        {
            var recipient = AgeRecipient.FromPassphrase("password", workFactor: 4);

            Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                new MemoryStream("scrypt mix"u8.ToArray()),
                new MemoryStream(),
                [recipient, new ExtensionRecipient()]));
        }

        [Fact]
        public void Native_Identities_Are_Tried_Before_Extension_Identities()
        {
            var correct = AgeKey.CreateX25519();
            var wrong = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("native first"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(correct.PublicKey)]);
            encrypted.Position = 0;

            var extension = new RecordingIdentity();
            var identities = new List<AgeIdentity>
            {
                extension,
                AgeIdentity.FromPrivateKey(wrong.PrivateKey),
                AgeIdentity.FromPrivateKey(correct.PrivateKey),
            };
            var originalOrder = identities.ToArray();
            using var output = new MemoryStream();

            AgeFile.Decrypt(encrypted, output, identities);

            Assert.Equal(originalOrder, identities);
            Assert.Equal(0, extension.Calls);
            Assert.Equal("native first"u8.ToArray(), output.ToArray());
        }

        private sealed class ExtensionRecipient : AgeRecipient, IAgeRecipientWithLabels
        {
            private readonly IReadOnlyList<string> labels;

            public ExtensionRecipient(IReadOnlyList<string>? labels = null)
            {
                this.labels = labels ?? [];
            }

            public override string Kind => "extension";

            public override IReadOnlyList<string> Labels => this.labels;

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                return
                [
                    new Stanza("extension", ["argument"], [.. fileKey]),
                    new Stanza("grease", [], []),
                ];
            }

            public IReadOnlyList<Stanza> WrapWithLabels(
                byte[] fileKey,
                out IReadOnlyList<string> labels)
            {
                labels = this.Labels;
                return this.Wrap(fileKey);
            }
        }

        private sealed class ExtensionIdentity : AgeIdentity
        {
            public IReadOnlyList<string> SeenTypes { get; private set; } = [];

            public override string Kind => "extension";

            public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
            {
                var seenTypes = new List<string>();
                byte[]? fileKey = null;
                foreach (var stanza in stanzas)
                {
                    seenTypes.Add(stanza.Type);
                    if (fileKey is null &&
                        string.Equals(stanza.Type, "extension", StringComparison.Ordinal))
                    {
                        fileKey = [.. stanza.Body];
                    }
                }

                this.SeenTypes = seenTypes;
                return fileKey;
            }
        }

        private sealed class RecordingIdentity : AgeIdentity
        {
            public int Calls
            {
                get; private set;
            }

            public override string Kind => "recording";

            public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
            {
                this.Calls++;
                return null;
            }
        }
    }
}
