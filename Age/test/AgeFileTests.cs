using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public class AgeFileTests
    {
        [Fact]
        public void Encrypt_Decrypt_RoundTrips_With_Age_Key()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = Encoding.UTF8.GetBytes(new string('a', (64 * 1024) + 17));
            using var input = new MemoryStream(plaintext);
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(input, encrypted, [AgeRecipient.FromPublicKey(key.PublicKey)]);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Encrypt_Decrypt_RoundTrips_Empty_File()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(new MemoryStream(), encrypted, [AgeRecipient.FromPublicKey(key.PublicKey)]);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Empty(output.ToArray());
        }

        [Fact]
        public void Encrypt_Decrypt_RoundTrips_With_Ssh_Rsa_Key()
        {
            using var rsa = RSA.Create(3072);

            var publicKey = SshRsaKey.ExportPublicKey(rsa);
            var plaintext = System.Text.Encoding.UTF8.GetBytes("rsa recipient");
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromSshPublicKey(publicKey)]);

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromSshPrivateKey(rsa)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Decrypt_Rejects_Tampered_Payload()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("hello"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            var bytes = encrypted.ToArray();
            bytes[^1] ^= 1;

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(new MemoryStream(bytes), new MemoryStream(), [AgeIdentity.FromPrivateKey(key.PrivateKey)]));
        }

        [Fact]
        public void Decrypt_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("fuzz"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            var source = encrypted.ToArray();
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
            var random = new Random(3449);

            Assert.InRange(source.Length, 1, 16 * 1024);

            for (var iteration = 0; iteration < 256; iteration++)
            {
                var mutated = source.ToArray();
                var changes = 1 + random.Next(8);
                for (var change = 0; change < changes; change++)
                {
                    mutated[random.Next(mutated.Length)] ^= (byte)(1 + random.Next(255));
                }

                try
                {
                    AgeFile.Decrypt(new MemoryStream(mutated), new MemoryStream(), [identity]);
                }
                catch (AgeException)
                {
                }
                catch (FormatException)
                {
                }
                catch (CryptographicException)
                {
                }
                catch (ArgumentException)
                {
                }
            }
        }

        [Fact]
        public void Encrypt_Decrypt_Large_Stream_Stays_Bounded()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[256 * 1024];
            Random.Shared.NextBytes(plaintext);
            using var input = new MemoryStream(plaintext);
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(input, encrypted, [AgeRecipient.FromPublicKey(key.PublicKey)]);
            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(encrypted, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
            Assert.True(encrypted.Length < plaintext.Length + (64 * 1024));
        }

        [Fact]
        public void Decrypt_Rejects_Wrong_Identity()
        {
            var recipient = AgeKey.CreateX25519();
            var stranger = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("hello"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(recipient.PublicKey)]);
            encrypted.Position = 0;

            Assert.Throws<AgeNoIdentityMatchException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(stranger.PrivateKey)]));
        }

        [Fact]
        public void Decrypt_Reports_StanzaTypes_And_IdentityFailures()
        {
            var recipient = AgeKey.CreateX25519();
            var secondRecipient = AgeKey.CreateX25519();
            var stranger = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("hello"u8.ToArray()),
                encrypted,
                [
                    new StaticRecipient("other", ["argument"], new byte[16]),
                    AgeRecipient.FromPublicKey(recipient.PublicKey),
                    AgeRecipient.FromPublicKey(secondRecipient.PublicKey),
                ]);
            encrypted.Position = 0;

            var exception = Assert.Throws<AgeNoIdentityMatchException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [
                    AgeIdentity.FromPrivateKey(stranger.PrivateKey),
                    AgeIdentity.FromPassphrase("not the passphrase"),
                ]));

            Assert.Equal(["other", "X25519", "X25519"], exception.StanzaTypes);
            Assert.Equal(2, exception.Errors.Count);
        }

        [Fact]
        public void Decrypt_Tries_Wrong_Identity_Before_Right_Identity_Without_Reordering()
        {
            var recipient = AgeKey.CreateX25519();
            var stranger = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("ordered identities"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(recipient.PublicKey)]);
            encrypted.Position = 0;
            var identities = new List<AgeIdentity>
            {
                AgeIdentity.FromPrivateKey(stranger.PrivateKey),
                AgeIdentity.FromPrivateKey(recipient.PrivateKey),
            };
            var originalOrder = identities.ToArray();
            using var output = new MemoryStream();

            AgeFile.Decrypt(encrypted, output, identities);

            Assert.Equal(originalOrder, identities);
            Assert.Equal("ordered identities"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void Decrypt_Uses_Fatal_Exception_For_Malformed_Header()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("header"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            var bytes = encrypted.ToArray();
            var version = Encoding.ASCII.GetBytes("age-encryption.org/v1");
            bytes[version.Length - 1] = (byte)'2';

            var exception = Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                new MemoryStream(bytes),
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]));

            Assert.IsNotType<AgeNoIdentityMatchException>(exception);
        }

        [Fact]
        public void Unwrap_Rejects_Malformed_Matching_Stanzas()
        {
            var key = AgeKey.CreateX25519();
            var fileKey = RandomNumberGenerator.GetBytes(16);
            var good = AgeRecipient.FromPublicKey(key.PublicKey).Wrap(fileKey)[0];
            var bad = new Stanza("X25519", [], new byte[32]);
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);

            Assert.Throws<AgeException>(() => identity.Unwrap([bad, good]));
        }

        [Fact]
        public void Unwrap_Rejects_All_Zero_X25519_Shared_Secret()
        {
            var key = AgeKey.CreateX25519();
            var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
            var stanza = new Stanza(
                "X25519",
                [AgeBase64.Encode(new byte[32])],
                new byte[32]);

            Assert.Throws<AgeException>(() => identity.Unwrap([stanza]));
        }

        [Fact]
        public void Unwrap_Rejects_Malformed_Scrypt_Stanza_Before_Valid_Stanza()
        {
            var fileKey = RandomNumberGenerator.GetBytes(16);
            var recipient = AgeRecipient.FromPassphrase("correct horse", workFactor: 4);
            var good = recipient.Wrap(fileKey)[0];
            var bad = new Stanza(
                "scrypt",
                [AgeBase64.Encode(new byte[16]), "4"],
                new byte[31]);
            var identity = AgeIdentity.FromPassphrase("correct horse");

            Assert.Throws<AgeException>(() => identity.Unwrap([bad, good]));
        }

        [Fact]
        public void Decrypt_Rejects_Malformed_Matching_Stanza_Before_Valid_Stanza()
        {
            var key = AgeKey.CreateX25519();
            var validRecipient = AgeRecipient.FromPublicKey(key.PublicKey);
            var malformedRecipient = new StaticRecipient("X25519", [], new byte[32]);
            using var input = new MemoryStream("malformed"u8.ToArray());
            using var encrypted = new MemoryStream();

            AgeFile.Encrypt(input, encrypted, [malformedRecipient, validRecipient]);
            encrypted.Position = 0;

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]));
        }

        [Fact]
        public void Decrypt_Accepts_Valid_Multi_Recipient_File()
        {
            var first = AgeKey.CreateX25519();
            var second = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("multi recipient"u8.ToArray()),
                encrypted,
                [
                    AgeRecipient.FromPublicKey(first.PublicKey),
                    AgeRecipient.FromPublicKey(second.PublicKey),
                ]);
            encrypted.Position = 0;
            using var output = new MemoryStream();

            AgeFile.Decrypt(
                encrypted,
                output,
                [AgeIdentity.FromPrivateKey(second.PrivateKey)]);

            Assert.Equal("multi recipient"u8.ToArray(), output.ToArray());
        }

        [Fact]
        public void Decrypt_Rejects_Oversize_Header_Budget()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("bound"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            encrypted.Position = 0;

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)],
                new AgeReadOptions { MaxHeaderBytes = 32 }));
        }

        [Fact]
        public void Decrypt_Rejects_Oversize_Payload_Budget()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("payload-limit"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            encrypted.Position = 0;

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)],
                new AgeReadOptions { MaxPayloadBytes = 4 }));
        }

        [Fact]
        public void File_Apis_RoundTrip()
        {
            var key = AgeKey.CreateX25519();
            var directory = Path.Combine(Path.GetTempPath(), "neotales-age-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                var plain = Path.Combine(directory, "plain.txt");
                var age = Path.Combine(directory, "plain.txt.age");
                var output = Path.Combine(directory, "plain.out");
                File.WriteAllText(plain, "file api");

                AgeFile.EncryptFile(plain, age, [AgeRecipient.FromPublicKey(key.PublicKey)]);
                AgeFile.DecryptFile(age, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

                Assert.Equal("file api", File.ReadAllText(output));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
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
