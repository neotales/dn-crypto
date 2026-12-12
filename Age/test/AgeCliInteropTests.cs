using System.Security.Cryptography;

namespace Neotales.Age.Tests
{

    public sealed class AgeCliInteropTests
    {
        private const string GoAgeExampleIdentity =
            "AGE-SECRET-KEY-184JMZMVQH3E6U0PSL869004Y3U2NYV7R30EU99CSEDNPH02YUVFSZW44VU";

        private const string GoAgeExamplePayloadBase64 =
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSA4aHJsTStaQkczRGQ0ZkYyK2E1ODN6ZFRJV0Rr" +
            "OC9SNDFrQ1lac3Z3VFc0CnlPNFBZZGxNV0RKK0N4Z1VOUnFZNVowVC9tK2czRkNoNWpJeEdMYkNWWGMKLS0t" +
            "IEkvaW1ldlp6eTgxMjBKU3ptSm5tbi9LTWszcDVBMTFWODNOazQxbTlOUEUKcMXlNiShUgdT+Sxa0Q7KsnO6" +
            "TWEXgHcT6DggQXod8soIGCJyyPhchXc0oTEaO3XpjQ6v";

        // Generated with `mise exec age -- age-keygen -o` in this environment on 2026-06-07.
        // The pair is a known answer: the public key is what the private key derives to,
        // so a Bech32 or X25519 defect shows up as a disagreement between two things
        // that cannot both be wrong, rather than as two fixtures wrong together.
        private const string CliPublicKey = "age1kzh33t59ftcywhsxyk4kkyrd8c5x2ulqpw3w5wv5plstajf4g5aqt3ma9r";
        private const string CliSecretKey = "AGE-SECRET-KEY-1M0J706Z6QXT0A4ALWZ098Q5AFLTWXCVXLFT8VFYAG24MXX56CUSQQLCA3H";

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Unit)]
        [Fact]
        public void Pinned_Key_Pair_Derives_The_Pinned_Public_Key()
        {
            var (identityHrp, secret) = Bech32.Decode(CliSecretKey);
            var publicKey = Bech32.Encode("age", X25519.ScalarMultBase(secret));
            try
            {
                Assert.Equal("age-secret-key-", identityHrp);
                Assert.Equal(32, secret.Length);
                Assert.Equal(CliPublicKey, publicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }

        // Generated with `mise exec age -- age -r <public key> -o`.
        private const string CliEncryptedPayload1Base64 =
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB4QVZQeDY5YnVaNERmYnVNSDJ3bE9jMG4rWGlyK0RXbEFHakVGYlJsbW53ClhRaUJzS0phTDJLMWFMallaam10N2RNd2x6cTE2Mk9ISGtET1JmbFYra1EKLS0tIFJhTkJpU0xyQ25xRGNhQW96R1YrSlhCanlYWG0vVmNNdVpGNnJPajQwUnMKWdqnjYaTQdZHJ4vU5m48rxY9m/feGXQbvDhfnEono6YNIU7YhHRZdIenn15m+nzufZTvLcPSVdRhYj1SGQosrskc";

        // Generated with `mise exec age -- age -r <public key> -o`.
        private const string CliEncryptedPayload2Base64 =
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSByTU9DWVN5SFZiNE5jWFhBVzMra0JGYzZlK29lMzM5ODREcTVaN3VjdzNNClNpbTNKYm02bHpFY2lXeFVUd0t5MnpjTml1Ym5aR2cvU2dlT1ppM1llY2MKLS0tIGVSN3B4MUt3L00zZzMrWjdNZlJqc0d0bm5EMDlBVHNNenVYaGxWMXE3blEKIuhmz81/1hNsZOAi63+EhgKhrNODrRz96pphv5w3uPb8ljqcEU599CfUPhCBlRWmRQ6mXMMgnpHXjoT5Y9TLnQOKl+7cbE5MV1vUzOX/8oWqz1NWtOyZUICPe3g=";

        // Generated with `mise exec age -- age -r <public key> -o`.
        private const string CliEncryptedPayload3Base64 =
            "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBSTzdUM2VYYTZjbDdnQkFvbmRZR0pIYkRwSkJMc3J5RW5iUDg0RGU1aFhRCnZCSXdnVlFaUnkvNE5sZHVCQmlXenRUcDBPb0xwbTJrTmhQM2xtMjlJUlEKLS0tIHZRQTdzN1llRElIZDI1bHVIQlpiemd6K1JzTWk3aXU4cGZnUjBCaXphenMKtxIeSLnUtuTxpXxfNRguEaHZ2yxpsfubTP2cLuXdEuOlAfDLKbMkletOZH4wspvIYZY+t91v+lXQ215pDH7n+bl4ixMB5W90";

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void Go_Age_Example_Fixture_Is_Compatible_With_Library()
        {
            // filippo.io/age v1.2.1 testdata/example.age.
            var encrypted = Convert.FromBase64String(GoAgeExamplePayloadBase64);
            using var input = new MemoryStream(encrypted);
            using var output = new MemoryStream();

            AgeFile.Decrypt(input, output, [AgeIdentity.FromPrivateKey(GoAgeExampleIdentity)]);

            Assert.Equal("Black lives matter."u8.ToArray(), output.ToArray());
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void Cli_Generated_Key_And_First_Message_Are_Compatible_With_Library()
        {
            VerifyCliEncryptedPayload(CliEncryptedPayload1Base64, "value from age cli generated keys\n"u8.ToArray());
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void Cli_Generated_Second_Message_Are_Compatible_With_Library()
        {
            VerifyCliEncryptedPayload(
                CliEncryptedPayload2Base64,
                "cli interoperability payload #2\nwith newline\nand third line\n"u8.ToArray());
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void Cli_Generated_Binary_Message_Are_Compatible_With_Library()
        {
            VerifyCliEncryptedPayload(CliEncryptedPayload3Base64, "binary\0\x01\x02 with emoji ✅ and spaces end\n"u8.ToArray());
        }

        private static void VerifyCliEncryptedPayload(string encryptedPayloadBase64, byte[] expectedPlaintext)
        {
            var directory = CreateTempDirectory();
            try
            {
                var encryptedPath = Path.Combine(directory, "input.age");
                var decryptedPath = Path.Combine(directory, "decrypted.txt");
                File.WriteAllBytes(encryptedPath, Convert.FromBase64String(encryptedPayloadBase64));

                AgeFile.DecryptFile(encryptedPath, decryptedPath, [AgeIdentity.FromPrivateKey(CliSecretKey)]);
                var decrypted = File.ReadAllBytes(decryptedPath);

                Assert.Equal(expectedPlaintext, decrypted);
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        private static string CreateTempDirectory()
        {
            return Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "neotales-age-cli-fs-" + Guid.NewGuid().ToString("N"))).FullName;
        }
    }
}
