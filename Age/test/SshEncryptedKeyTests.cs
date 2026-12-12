using System.Security.Cryptography;
using System.Text;
namespace Neotales.Age.Tests
{

    public class SshEncryptedKeyTests
    {
        private const string Ed25519PublicKey =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKaVctg4/hmFbfofTv+yrC2IweO/Dd2AVDijFpaMO9fm";

        private const string OtherEd25519PublicKey =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINbTd+xfSBYKR/1Hp7FsoxwQAdIOk1Khye6ALBj7e1CV";

        private const string RsaPublicKey =
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCky7Clp8I3LVoqZWtat+QR6KmM0evFilmFhwenINIBbb8eS3ftDSkQy2YRrlAvO3h4EZffOIxANGL/yKVlRCIzvjsphi+tTHscZsQhwMnLEmxEayTq20hZKcwNA8TQdh2TW/w0KZmNZcxlTn4IK8W16komHcoH/qrRiXq8z3ROcfnv3Q4Hll9MUCwBkfy2DdBpWUMidQ1dAK4i3vXdseF74hJ0jFbPtS5mlpOsJZa0sdH1dnEl5M8wZS3PxyzM6JMkgzG7INp4sO/xGIisjl/QuSh2Fu93/EogdGXxIZChniUfzBx1DaHlerPPNSMP+uLbaOIAQrIPozhfdUdsCFDMoB7/PA6g1WVYZWAqjBZZW/GMOzPhih57NIFBSyMTzMi1KS6OBvYJvPf4IcvOa3May9ylLG/wZVhrHlQPbSsbRrraVtJ1P4gGQJ5U4d2AD2q+XtMb5f2i/holMXTVQl7Fa7RYi1TblDuW5OZCvmIawePBXAYbPg0OVFs3vAVEuAM=";

        private const string EncryptedEd25519 = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABCuvb97i7
        U6Dz4+4SaF3kK1AAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIKaVctg4/hmFbfof
        Tv+yrC2IweO/Dd2AVDijFpaMO9fmAAAAoMO7yEnisRmzFdiExNt3XTYuLdP9m3jgOCroiF
        TtBhh1lAB2qggzWExMRP3Ak8+AloXEcWiACwBYnqwxhQMh0RDCDKC/H/4SXO+ds4HFWil+
        4bGF9wYZFU7IEjIK91CPGJ6YoWPn9dSdEjjbuCJtOMwHsysGyw5n/qSFPmSAPmA4YL2OzM
        WFOJ5gB5o1LKZkDTcdt7kPziIoVd5QkqpnYsE=
        -----END OPENSSH PRIVATE KEY-----
        """;

        private const string EncryptedEd25519Cbc = """
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jYmMAAAAGYmNyeXB0AAAAGAAAABCuvb97i7U6Dz4+
        4SaF3kK1AAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIKaVctg4/hmFbfofTv+yrC2IweO/
        Dd2AVDijFpaMO9fmAAAAoDJN/LV+H3qJmaqfgqxToPS8w3FgKozrHGWA8mnZIpq9cTefrze+rTSM
        Y2ctbobv4wl94HYbE81x7IwU3l2TpJ020qcbo7sBG4lnu08+1jbuOqM3WIlPgcY8XW1e5sZWfgvu
        Od1ZGQMZE7D9QzGVPJdx/RzLEgWY4OdrdtGAbNbU0s46q1Jk/y1HlaQk2Z4F538smmVfVCuqQX5T
        PnfAchU=
        -----END OPENSSH PRIVATE KEY-----
        """;

        private const string EncryptedLegacyRsa = """
            -----BEGIN RSA PRIVATE KEY-----
            Proc-Type: 4,ENCRYPTED
            DEK-Info: AES-128-CBC,8045E7CF19D7794F4ADF5AC63179D985

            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
            -----END RSA PRIVATE KEY-----
        """;

        [Fact]
        public void FromSshPrivateKey_Decrypts_OpenSSH_And_Legacy_Rsa_Keys()
        {
            var ed25519 = AgeIdentity.FromSshPrivateKey(EncryptedEd25519, "password");
            var ed25519Cbc = AgeIdentity.FromSshPrivateKey(EncryptedEd25519Cbc, "password");
            var rsa = AgeIdentity.FromSshPrivateKey(EncryptedLegacyRsa, "password");

            Assert.Equal("ssh-ed25519", ed25519.Kind);
            Assert.Equal("ssh-ed25519", ed25519Cbc.Kind);
            Assert.Equal("ssh-rsa", rsa.Kind);
        }

        [Fact]
        public void EncryptedIdentity_Clears_The_Callback_Passphrase()
        {
            var passphrase = Encoding.UTF8.GetBytes("password");
            var identity = AgeIdentity.FromEncryptedSshPrivateKey(
                Ed25519PublicKey,
                EncryptedEd25519,
                () => passphrase);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("payload"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromSshPublicKey(Ed25519PublicKey)]);
            encrypted.Position = 0;

            AgeFile.Decrypt(encrypted, new MemoryStream(), [identity]);

            Assert.All(passphrase, value => Assert.Equal(0, value));
            identity.Dispose();
        }

        [Fact]
        public void EncryptedIdentity_Rejects_An_Oversized_Key_Before_Copying()
        {
            var oversizedBytes = new byte[AgeIdentity.MaximumSecretBytes + 1];
            Assert.Throws<ArgumentException>(() => AgeIdentity.FromEncryptedSshPrivateKey(
                Ed25519PublicKey,
                oversizedBytes,
                () => new byte[1]));

            var oversizedText = new string('A', AgeIdentity.MaximumSecretBytes + 1);
            Assert.Throws<ArgumentException>(() => AgeIdentity.FromEncryptedSshPrivateKey(
                Ed25519PublicKey,
                oversizedText,
                () => "password"));
        }

        [Fact]
        public void EncryptedIdentity_Does_Not_Call_The_Callback_For_A_NonMatch()
        {
            var calls = 0;
            var identity = AgeIdentity.FromEncryptedSshPrivateKey(
                Ed25519PublicKey,
                EncryptedEd25519,
                () =>
                {
                    calls++;
                    return Encoding.UTF8.GetBytes("password");
                });
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("wrong"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromSshPublicKey(OtherEd25519PublicKey)]);
            encrypted.Position = 0;

            Assert.Throws<AgeNoIdentityMatchException>(() => AgeFile.Decrypt(
                encrypted,
                new MemoryStream(),
                [identity]));
            Assert.Equal(0, calls);
        }

        [Fact]
        public void EncryptedIdentity_Caches_Only_After_A_Successful_Match()
        {
            var calls = 0;
            var identity = AgeIdentity.FromEncryptedSshPrivateKey(
                Ed25519PublicKey,
                EncryptedEd25519,
                () =>
                {
                    calls++;
                    return Encoding.UTF8.GetBytes("password");
                });
            var recipient = AgeRecipient.FromSshPublicKey(Ed25519PublicKey);

            for (var attempt = 0; attempt < 2; attempt++)
            {
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(new MemoryStream("match"u8.ToArray()), encrypted, [recipient]);
                encrypted.Position = 0;
                using var output = new MemoryStream();
                AgeFile.Decrypt(encrypted, output, [identity]);
                Assert.Equal("match"u8.ToArray(), output.ToArray());
            }

            Assert.Equal(1, calls);
        }

        [Fact]
        public void EncryptedIdentity_Does_Not_Cache_A_Public_Key_Mismatch()
        {
            var calls = 0;
            var identity = AgeIdentity.FromEncryptedSshPrivateKey(
                OtherEd25519PublicKey,
                EncryptedEd25519,
                () =>
                {
                    calls++;
                    return Encoding.UTF8.GetBytes("password");
                });
            var recipient = AgeRecipient.FromSshPublicKey(OtherEd25519PublicKey);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(new MemoryStream("mismatch"u8.ToArray()), encrypted, [recipient]);

            for (var attempt = 0; attempt < 2; attempt++)
            {
                encrypted.Position = 0;
                Assert.Throws<InvalidOperationException>(() => AgeFile.Decrypt(
                    encrypted,
                    new MemoryStream(),
                    [identity]));
            }

            Assert.Equal(2, calls);
        }

        [Fact]
        public void EncryptedIdentity_Supports_Rsa()
        {
            var calls = 0;
            var identity = AgeIdentity.FromEncryptedSshPrivateKey(
                RsaPublicKey,
                EncryptedLegacyRsa,
                () =>
                {
                    calls++;
                    return "password"u8.ToArray();
                });
            var recipient = AgeRecipient.FromSshPublicKey(RsaPublicKey);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(new MemoryStream("rsa"u8.ToArray()), encrypted, [recipient]);
            encrypted.Position = 0;
            using var output = new MemoryStream();

            AgeFile.Decrypt(encrypted, output, [identity]);

            Assert.Equal("rsa"u8.ToArray(), output.ToArray());
            Assert.Equal(1, calls);
        }

        [Fact]
        public void FromSshPrivateKey_Rejects_An_Encrypted_Pkcs8_Key()
        {
            var pem = """
        -----BEGIN ENCRYPTED PRIVATE KEY-----
        AQID
        -----END ENCRYPTED PRIVATE KEY-----
        """;

            Assert.Throws<FormatException>(
                () => AgeIdentity.FromSshPrivateKey(pem, "password"));
        }

        [Fact]
        public void FromSshPrivateKey_Rejects_The_Wrong_Passphrase()
        {
            Assert.Throws<FormatException>(
                () => AgeIdentity.FromSshPrivateKey(EncryptedEd25519, "wrong"));
            Assert.Throws<CryptographicException>(
                () => AgeIdentity.FromSshPrivateKey(EncryptedLegacyRsa, "wrong"));
        }
    }
}
