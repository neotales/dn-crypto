using System.Security.Cryptography;

namespace Neotales.Age.Tests
{

    public class SshAuthorizedKeyTests
    {
        private const string Ed25519Key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9pO5pz22JZEasoS2LEWWvJiUYI9M6l1uZc31FGYMXa";

        private static string RsaKey
        {
            get
            {
                using var rsa = RSA.Create(3072);
                return SshRsaKey.ExportPublicKey(rsa);
            }
        }

        [Fact]
        public void FromSshPublicKey_Accepts_Options_Tabs_And_Comments()
        {
            var inputs = new[]
            {
                "  " + Ed25519Key + "  comment  ",
                "restrict " + Ed25519Key + " comment",
                "command=\"echo hello world\",restrict " + Ed25519Key,
                Ed25519Key.Replace("ssh-ed25519 ", "ssh-ed25519\t"),
                "  restrict  " + RsaKey + "\tcomment",
            };

            foreach (var input in inputs)
            {
                Assert.Equal(
                    input.Contains("ssh-rsa", StringComparison.Ordinal) ? "ssh-rsa" : "ssh-ed25519",
                    AgeRecipient.FromSshPublicKey(input).Kind);
            }
        }

        [Fact]
        public void FromSshPublicKey_Skips_Blank_And_Comment_Lines()
        {
            var input = "\n# ignored\n\n" + Ed25519Key + "\n";

            Assert.Equal("ssh-ed25519", AgeRecipient.FromSshPublicKey(input).Kind);
        }

        [Fact]
        public void FromSshPublicKey_Rejects_A_Declared_Type_Mismatch()
        {
            var mismatch = "ssh-rsa " + Ed25519Key["ssh-ed25519 ".Length..];

            Assert.Throws<FormatException>(() => AgeRecipient.FromSshPublicKey(mismatch));
        }
    }
}
