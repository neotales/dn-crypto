using System.Security.Cryptography;
using System.Text;

namespace Neotales.Crypto.Tests
{

    public class AeadCipherTests
    {
        [Fact]
        public void Encrypt_AesGcm_Matches_Nist_Empty_Plaintext_Vector()
        {
            var actual = AeadCipher.Encrypt(
                AeadAlgorithm.AesGcm,
                new byte[16],
                new byte[12],
                [],
                []);

            Assert.Equal("58E2FCCEFA7E3061367F1D57A4E7455A", Convert.ToHexString(actual));
        }

        [Fact]
        public void Encrypt_ChaCha20Poly1305_Matches_Rfc8439_Vector()
        {
            var key = Convert.FromHexString(
                "808182838485868788898A8B8C8D8E8F" +
                "909192939495969798999A9B9C9D9E9F");
            var nonce = Convert.FromHexString("070000004041424344454647");
            var associatedData = Convert.FromHexString("50515253C0C1C2C3C4C5C6C7");
            var plaintext = Encoding.ASCII.GetBytes(
                "Ladies and Gentlemen of the class of '99: If I could offer you only one " +
                "tip for the future, sunscreen would be it.");

            var actual = AeadCipher.Encrypt(AeadAlgorithm.ChaCha20Poly1305, key, nonce, plaintext, associatedData);

            Assert.Equal(
                Convert.FromHexString(
                    "D31A8D34648E60DB7B86AFBC53EF7EC2" +
                    "A4ADED51296E08FEA9E2B5A736EE62D6" +
                    "3DBEA45E8CA9671282FAFB69DA92728B" +
                    "1A71DE0A9E060B2905D6A5B67ECD3B36" +
                    "92DDBD7F2D778B8C9803AEE328091B58" +
                    "FAB324E4FAD675945585808B4831D7BC" +
                    "3FF4DEF08E4B7A9DE576D26586CEC64B" +
                    "61161AE10B594F09E26A7E902ECBD0600691"),
                actual);
        }

        [Theory]
        [InlineData(AeadAlgorithm.AesGcm)]
        [InlineData(AeadAlgorithm.ChaCha20Poly1305)]
        public void Encrypt_And_TryDecrypt_RoundTrip(AeadAlgorithm algorithm)
        {
            var key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
            var nonce = Enumerable.Range(0, 12).Select(static value => (byte)value).ToArray();
            var plaintext = "authenticated plaintext"u8.ToArray();
            var associatedData = "context"u8.ToArray();

            var ciphertext = AeadCipher.Encrypt(algorithm, key, nonce, plaintext, associatedData);

            Assert.True(AeadCipher.TryDecrypt(algorithm, key, nonce, ciphertext, associatedData, out var decrypted));
            Assert.Equal(plaintext, decrypted);
        }

        [Fact]
        public void Encrypt_And_TryDecrypt_XChaCha20Poly1305_RoundTrip()
        {
            var key = Enumerable.Range(0, 32).Select(static value => (byte)value).ToArray();
            var nonce = Enumerable.Range(0, 24).Select(static value => (byte)value).ToArray();
            var plaintext = "authenticated plaintext"u8.ToArray();
            var associatedData = "context"u8.ToArray();

            var ciphertext = AeadCipher.Encrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, plaintext, associatedData);

            Assert.True(AeadCipher.TryDecrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, ciphertext, associatedData, out var decrypted));
            Assert.Equal(plaintext, decrypted);
        }

        [Fact]
        public void Encrypt_XChaCha20Poly1305_Matches_The_Draft_Vector()
        {
            var key = Convert.FromHexString(
                "808182838485868788898A8B8C8D8E8F" +
                "909192939495969798999A9B9C9D9E9F");
            var nonce = Convert.FromHexString(
                "404142434445464748494A4B4C4D4E4F" +
                "5051525354555657");
            var associatedData = Convert.FromHexString("50515253C0C1C2C3C4C5C6C7");
            var plaintext = Convert.FromHexString(
                "4C616469657320616E642047656E746C656D656E206F662074686520636C617373206F66" +
                "202739393A204966204920636F756C64206F6666657220796F75206F6E6C79206F6E6520" +
                "74697020666F7220746865206675747572652C2073756E73637265656E20776F756C6420" +
                "62652069742E");

            var actual = AeadCipher.Encrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, plaintext, associatedData);

            Assert.Equal(
                Convert.FromHexString(
                    "BD6D179D3E83D43B9576579493C0E939" +
                    "572A1700252BFACCBED2902C21396CBB" +
                    "731C7F1B0B4AA6440BF3A82F4EDA7E39" +
                    "AE64C6708C54C216CB96B72E1213B452" +
                    "2F8C9BA40DB5D945B11B69B982C1BB9E" +
                    "3F3FAC2BC369488F76B2383565D3FFF9" +
                    "21F9664C97637DA9768812F615C68B13" +
                    "B52EC0875924C1C7987947DEAFD8780A" +
                    "CF49"),
                actual);
        }

        [Fact]
        public void Encrypt_XChaCha20Poly1305_Matches_The_Libsodium_Vector()
        {
            // https://github.com/jedisct1/libsodium/blob/master/test/default/aead_xchacha20poly1305.exp
            var key = Convert.FromHexString(
                "808182838485868788898A8B8C8D8E8F" +
                "909192939495969798999A9B9C9D9E9F");
            var nonce = Convert.FromHexString(
                "07000000404142434445464748494A4B" +
                "4C4D4E4F50515253");
            var associatedData = Convert.FromHexString("50515253C0C1C2C3C4C5C6C7");
            var plaintext =
                "Ladies and Gentlemen of the class of '99: If I could offer you " +
                "only one tip for the future, sunscreen would be it.";

            var actual = AeadCipher.Encrypt(
                AeadAlgorithm.XChaCha20Poly1305,
                key,
                nonce,
                System.Text.Encoding.ASCII.GetBytes(plaintext),
                associatedData);

            Assert.Equal(
                Convert.FromHexString(
                    "F8EBEA4875044066FC162A0604E171FE" +
                    "ECFB3D20425248563BCFD5A155DCC47B" +
                    "BDA70B86E5AB9B55002BD1274C02DB35" +
                    "321ACD7AF8B2E2D25015E136B7679458" +
                    "E9F43243BF719D639BADB5FEAC03F80A" +
                    "19A96EF10CB1D15333A837B90946BA38" +
                    "54EE74DA3F2585EFC7E1E170E17E15E5" +
                    "63E77601F4F85CAFA8E5877614E143E6" +
                    "8420"),
                actual);
        }

        [Fact]
        public void Encrypt_XChaCha20Poly1305_Matches_The_Go_Vector()
        {
            // Go source: chacha20poly1305_vectors_test.go.
            var actual = AeadCipher.Encrypt(AeadAlgorithm.XChaCha20Poly1305, new byte[32], new byte[24], new byte[15], []);

            Assert.Equal(
                Convert.FromHexString(
                    "789E9689E5208D7FD9E1F3C5B5341FB2" +
                    "F7033812AC9EBD3745E2C99C7BBFEB"),
                actual);
        }

        [Fact]
        public void Encrypt_XChaCha20Poly1305_Rejects_A_Nonstandard_Nonce_Length()
        {
            Assert.Throws<ArgumentException>(() => AeadCipher.Encrypt(
                AeadAlgorithm.XChaCha20Poly1305,
                new byte[32],
                new byte[12],
                "data"u8,
                []));
        }

        [Fact]
        public void TryDecrypt_XChaCha20Poly1305_Clears_A_Caller_Buffer_After_Authentication_Failure()
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var nonce = RandomNumberGenerator.GetBytes(24);
            var ciphertext = AeadCipher.Encrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, "plaintext"u8, []);
            ciphertext[^1] ^= 1;
            var plaintext = Enumerable.Repeat((byte)0xff, 9).ToArray();

            Assert.False(AeadCipher.TryDecrypt(
                AeadAlgorithm.XChaCha20Poly1305,
                key,
                nonce,
                ciphertext,
                [],
                plaintext));
            Assert.Equal(new byte[plaintext.Length], plaintext);
        }

        [Fact]
        public void XChaCha20Poly1305_Bounded_Randomized_RoundTrips_Reject_Tampering()
        {
            for (var iteration = 0; iteration < 64; iteration++)
            {
                var key = RandomNumberGenerator.GetBytes(32);
                var nonce = RandomNumberGenerator.GetBytes(24);
                var plaintext = RandomNumberGenerator.GetBytes(iteration % 257);
                var associatedData = RandomNumberGenerator.GetBytes(iteration % 67);
                var ciphertext = AeadCipher.Encrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, plaintext, associatedData);
                var output = new byte[plaintext.Length];

                Assert.True(AeadCipher.TryDecrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, ciphertext, associatedData, output));
                Assert.Equal(plaintext, output);

                ciphertext[ciphertext.Length / 2] ^= 1;
                output.AsSpan().Fill(0xff);
                Assert.False(AeadCipher.TryDecrypt(AeadAlgorithm.XChaCha20Poly1305, key, nonce, ciphertext, associatedData, output));
                Assert.Equal(new byte[output.Length], output);
            }
        }

        [Fact]
        public void TryDecrypt_Rejects_A_Tampered_Tag()
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = AeadCipher.Encrypt(AeadAlgorithm.ChaCha20Poly1305, key, nonce, "plaintext"u8, []);
            ciphertext[^1] ^= 1;

            Assert.False(AeadCipher.TryDecrypt(
                AeadAlgorithm.ChaCha20Poly1305,
                key,
                nonce,
                ciphertext,
                [],
                out var plaintext));
            Assert.Empty(plaintext);
        }

        [Fact]
        public void TryDecrypt_Clears_A_Caller_Buffer_After_Authentication_Failure()
        {
            var key = RandomNumberGenerator.GetBytes(32);
            var nonce = RandomNumberGenerator.GetBytes(12);
            var ciphertext = AeadCipher.Encrypt(AeadAlgorithm.AesGcm, key, nonce, "plaintext"u8, []);
            ciphertext[^1] ^= 1;
            var plaintext = Enumerable.Repeat((byte)0xff, 9).ToArray();

            Assert.False(AeadCipher.TryDecrypt(AeadAlgorithm.AesGcm, key, nonce, ciphertext, [], plaintext));
            Assert.Equal(new byte[plaintext.Length], plaintext);
        }

        [Fact]
        public void TryDecrypt_Clears_A_Caller_Buffer_After_A_Length_Failure()
        {
            var plaintext = Enumerable.Repeat((byte)0xff, 4).ToArray();

            Assert.False(AeadCipher.TryDecrypt(
                AeadAlgorithm.AesGcm,
                new byte[32],
                new byte[12],
                new byte[AeadCipher.TagSizeInBytes],
                [],
                plaintext));
            Assert.Equal(new byte[plaintext.Length], plaintext);
        }
    }

}
