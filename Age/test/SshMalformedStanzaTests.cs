using System.Security.Cryptography;

using Neotales.Crypto;

namespace Neotales.Age.Tests
{

    public class SshMalformedStanzaTests
    {
        [Fact]
        public void Ed25519_Structural_Errors_Are_Fatal_And_Aead_Errors_Are_Not()
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            var publicKey = new byte[32];
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            var wireKey = SshEd25519Key.BuildWireKey(publicKey);
            var identity = new SshEd25519AgeIdentity(seed, publicKey, wireKey);
            var recipient = new SshEd25519AgeRecipient(
                Ed25519Conversion.PublicKeyToX25519(publicKey),
                wireKey);
            var fileKey = RandomNumberGenerator.GetBytes(16);
            var valid = recipient.Wrap(fileKey)[0];
            var fingerprint = SshFingerprint.Create(wireKey);

            Assert.Throws<FormatException>(() => identity.Unwrap([
                new Stanza("ssh-ed25519", [fingerprint], new byte[32]),
            ]));
            Assert.Throws<FormatException>(() => identity.Unwrap([
                new Stanza("ssh-ed25519", [fingerprint, "not-base64"], new byte[32]),
            ]));
            Assert.Throws<FormatException>(() => identity.Unwrap([
                new Stanza(
                    "ssh-ed25519",
                    [fingerprint, AgeBase64.Encode(new byte[31])],
                    new byte[32]),
            ]));
            Assert.ThrowsAny<Exception>(() => identity.Unwrap([
                new Stanza(
                    "ssh-ed25519",
                    [fingerprint, AgeBase64.Encode(new byte[32])],
                    valid.Body),
            ]));

            var badBody = new Stanza(
                "ssh-ed25519",
                valid.Args,
                new byte[3]);
            Assert.Equal(fileKey, identity.Unwrap([badBody, valid]));
        }

        [Fact]
        public void Rsa_Structural_Errors_Are_Fatal_And_Oaep_Errors_Are_Not()
        {
            using var rsa = RSA.Create(3072);
            var publicKey = SshRsaKey.ExportPublicKey(rsa);
            var recipient = AgeRecipient.FromSshPublicKey(publicKey);
            var identity = AgeIdentity.FromSshPrivateKey(rsa);
            var fileKey = RandomNumberGenerator.GetBytes(16);
            var valid = ((SshRsaAgeRecipient)recipient).Wrap(fileKey)[0];
            var fingerprint = valid.Args[0];

            Assert.Throws<FormatException>(() => identity.Unwrap([
                new Stanza("ssh-rsa", [], valid.Body),
            ]));

            var badBody = new Stanza("ssh-rsa", valid.Args, new byte[3]);
            Assert.Equal(fileKey, identity.Unwrap([badBody, valid]));
        }

        [Fact]
        public void Fingerprint_Collision_Falls_Through_To_A_Later_Stanza()
        {
            using var rsa = RSA.Create(3072);
            var publicKey = SshRsaKey.ExportPublicKey(rsa);
            var targetRecipient = (SshRsaAgeRecipient)AgeRecipient.FromSshPublicKey(publicKey);
            var targetIdentity = AgeIdentity.FromSshPrivateKey(rsa);
            using var otherRsa = RSA.Create(3072);
            var otherPublicKey = SshRsaKey.ExportPublicKey(otherRsa);
            var otherRecipient = (SshRsaAgeRecipient)AgeRecipient.FromSshPublicKey(otherPublicKey);
            var targetFileKey = RandomNumberGenerator.GetBytes(16);
            var target = targetRecipient.Wrap(targetFileKey)[0];
            var collision = otherRecipient.Wrap(RandomNumberGenerator.GetBytes(16))[0];
            collision.Args[0] = target.Args[0];

            Assert.Equal(targetFileKey, targetIdentity.Unwrap([collision, target]));
        }
    }
}
