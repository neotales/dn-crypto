using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class KeyWrapTests
    {
        [Fact]
        public void Wrap_And_Unwrap_Matches_Rfc3394_Section_4_1()
        {
            var keyEncryptionKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            var keyData = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
            var expected = Convert.FromHexString(
                "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");

            var wrapped = KeyWrap.Wrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, keyData);

            Assert.Equal(expected, wrapped);
            Assert.True(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, wrapped, out var unwrapped));
            Assert.Equal(keyData, unwrapped);
        }

        [Theory]
        [InlineData(
            "000102030405060708090A0B0C0D0E0F1011121314151617",
            "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D")]
        [InlineData(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7")]
        public void Wrap_And_Unwrap_Matches_Rfc3394_Sections_4_2_And_4_3(string keyEncryptionKeyHex, string wrappedKeyDataHex)
        {
            var keyEncryptionKey = Convert.FromHexString(keyEncryptionKeyHex);
            var keyData = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
            var expected = Convert.FromHexString(wrappedKeyDataHex);

            var wrapped = KeyWrap.Wrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, keyData);

            Assert.Equal(expected, wrapped);
            Assert.True(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, wrapped, out var unwrapped));
            Assert.Equal(keyData, unwrapped);
        }

        [Fact]
        public void TryUnwrap_Clears_Output_After_An_Integrity_Failure()
        {
            var keyEncryptionKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            var wrapped = Convert.FromHexString(
                "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
            wrapped[^1] ^= 1;

            Assert.False(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, wrapped, out var keyData));
            Assert.Empty(keyData);
        }

        [Theory]
        [InlineData(
            "C37B7E6492584340BED12207808941155068F738",
            "138BDEAA9B8FA7FC61F97742E72248EE5AE6AE5360D1AE6A5F54F373FA543B6A")]
        [InlineData("466F7250617369", "AFBEB0F07DFBF5419200F2CCB50BB24F")]
        public void Wrap_And_Unwrap_Matches_Rfc5649_Section_6(string keyDataHex, string wrappedKeyDataHex)
        {
            var keyEncryptionKey = Convert.FromHexString(
                "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
            var keyData = Convert.FromHexString(keyDataHex);
            var expected = Convert.FromHexString(wrappedKeyDataHex);

            var wrapped = KeyWrap.Wrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, keyData);

            Assert.Equal(expected, wrapped);
            Assert.True(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, wrapped, out var unwrapped));
            Assert.Equal(keyData, unwrapped);
        }

        [Fact]
        public void TryUnwrap_WithPadding_Clears_Output_After_An_Integrity_Failure()
        {
            var keyEncryptionKey = Convert.FromHexString(
                "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
            var wrapped = Convert.FromHexString("AFBEB0F07DFBF5419200F2CCB50BB24F");
            wrapped[^1] ^= 1;

            Assert.False(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, wrapped, out var keyData));
            Assert.Empty(keyData);
        }

        [Fact]
        public void TryUnwrap_WithPadding_Rejects_Nonzero_Padding()
        {
            var keyEncryptionKey = Convert.FromHexString(
                "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
            var plaintext = new byte[16];
            plaintext[0] = 0xa6;
            plaintext[1] = 0x59;
            plaintext[2] = 0x59;
            plaintext[3] = 0xa6;
            BinaryPrimitives.WriteUInt32BigEndian(plaintext.AsSpan(4), 1);
            plaintext[9] = 0x42;
            var wrapped = EncryptAesEcb(keyEncryptionKey, plaintext);

            Assert.False(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, wrapped, out var keyData));
            Assert.Empty(keyData);
        }

        [Fact]
        public void TryUnwrap_WithPadding_Rejects_An_Invalid_Mli()
        {
            var keyEncryptionKey = Convert.FromHexString(
                "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
            var plaintext = new byte[16];
            plaintext[0] = 0xa6;
            plaintext[1] = 0x59;
            plaintext[2] = 0x59;
            plaintext[3] = 0xa6;
            var wrapped = EncryptAesEcb(keyEncryptionKey, plaintext);

            Assert.False(KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, wrapped, out var keyData));
            Assert.Empty(keyData);
        }

        [Theory]
        [InlineData(15)]
        [InlineData(17)]
        public void Wrap_Rejects_Invalid_Key_Data_Lengths(int keyDataLength)
        {
            Assert.Throws<ArgumentException>(() => KeyWrap.Wrap(KeyWrapAlgorithm.AesKeyWrap, new byte[16], new byte[keyDataLength]));
        }

        [Fact]
        public void Wrap_Rejects_Key_Data_Over_One_Mebibyte()
        {
            Assert.Throws<ArgumentException>(() => KeyWrap.Wrap(KeyWrapAlgorithm.AesKeyWrap, new byte[16], new byte[(1024 * 1024) + 8]));
        }

        private static byte[] EncryptAesEcb(byte[] key, byte[] plaintext)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.Key = key;
            using var encryptor = aes.CreateEncryptor();
            var ciphertext = new byte[plaintext.Length];
            encryptor.TransformBlock(plaintext, 0, plaintext.Length, ciphertext, 0);
            return ciphertext;
        }
    }

}
