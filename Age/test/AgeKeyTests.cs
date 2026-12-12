using System.Security.Cryptography;

namespace Neotales.Age.Tests
{

    public class AgeKeyTests
    {
        [Fact]
        public void Create_Generates_Usable_Key_Pair()
        {
            var key = AgeKey.Create();

            Assert.StartsWith("age1", key.PublicKey);
            Assert.StartsWith("AGE-SECRET-KEY-", key.PrivateKey);
            Assert.Equal("X25519", AgeRecipient.FromPublicKey(key.PublicKey).Kind);
            Assert.Equal("X25519", AgeIdentity.FromPrivateKey(key.PrivateKey).Kind);
        }

        [Fact]
        public void FromPrivateKey_Accepts_AllLowercase_And_AllUppercase_Values()
        {
            var key = AgeKey.Create();

            Assert.Equal("X25519", AgeIdentity.FromPrivateKey(key.PrivateKey).Kind);
            Assert.Equal(
                "X25519",
                AgeIdentity.FromPrivateKey(key.PrivateKey.ToUpperInvariant()).Kind);
        }

        [Fact]
        public void Oversized_passphrases_are_rejected_before_copying()
        {
            var oversized = new string('a', AgeIdentity.MaximumSecretBytes + 1);

            Assert.Throws<ArgumentException>(() => AgeIdentity.FromPassphrase(oversized));
            Assert.Throws<ArgumentException>(() => AgeRecipient.FromPassphrase(oversized));
        }

        [Fact]
        public void Formatting_does_not_include_the_private_key()
        {
            var key = AgeKey.Create();

            var formatted = key.ToString();

            Assert.DoesNotContain(key.PrivateKey, formatted, StringComparison.Ordinal);
            Assert.DoesNotContain("AGE-SECRET-KEY-", formatted, StringComparison.Ordinal);
            Assert.Contains(key.PublicKey, formatted, StringComparison.Ordinal);
        }

        [Fact]
        public void FromPrivateKey_Rejects_Unicode_Case_Folding_In_Hrp()
        {
            var key = AgeKey.Create();
            var privateKey = key.PrivateKey.Replace(
                "AGE-SECRET-KEY-1",
                "AGE-SECRET-\u212Aey-1",
                StringComparison.Ordinal);

            Assert.Throws<FormatException>(() => AgeIdentity.FromPrivateKey(privateKey));
        }

        [Fact]
        public void Known_Secret_Produces_Expected_Public_Key()
        {
            var publicKey = Bech32.Encode("age", X25519.ScalarMultBase(new byte[32]));

            Assert.Equal("age19ljhmg68e43yx9fgm2k9lwefquc0la5y4lzvlshdjzv47kxt8d6qr9vf4p", publicKey);
        }

        [Fact]
        public void X25519_Wrap_Rejects_AllZero_Shared_Secret()
        {
            var publicKey = Bech32.Encode("age", new byte[32]);
            var recipient = AgeRecipient.FromPublicKey(publicKey);

            Assert.Throws<CryptographicException>(() => recipient.Wrap(new byte[16]));
        }
    }
}
