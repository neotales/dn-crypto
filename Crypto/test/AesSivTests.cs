namespace Neotales.Crypto.Tests
{

    public class AesSivTests
    {
        [Fact]
        public void Encrypt_Matches_Rfc5297_Deterministic_Vector()
        {
            var key = Convert.FromHexString(
                "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0" +
                "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
            var associatedData = Convert.FromHexString(
                "101112131415161718191a1b1c1d1e1f" +
                "2021222324252627");
            var plaintext = Convert.FromHexString("112233445566778899aabbccddee");
            var expected = Convert.FromHexString(
                "85632d07c6e8f37f950acd320a2ecc93" +
                "40c02b9690c4dc04daef7f6afe5c");

            var encrypted = AesSiv.Encrypt(key, plaintext, associatedData);

            Assert.Equal(expected, encrypted);
        }

        [Fact]
        public void TryDecrypt_RoundTrips_And_Rejects_Tampering()
        {
            var key = Convert.FromHexString(
                "000102030405060708090a0b0c0d0e0f" +
                "101112131415161718191a1b1c1d1e1f");
            var associatedData = Convert.FromHexString("00112233445566778899aabbccddeeff");
            var plaintext = Convert.FromHexString("0102030405060708090a0b0c");
            var encrypted = AesSiv.Encrypt(key, plaintext, associatedData);

            Assert.True(AesSiv.TryDecrypt(key, encrypted, associatedData, out var decrypted));
            Assert.Equal(plaintext, decrypted);

            encrypted[^1] ^= 1;
            Assert.False(AesSiv.TryDecrypt(key, encrypted, associatedData, out _));
        }

        [Fact]
        public void Encrypt_Rejects_Invalid_Key_Size()
        {
            // The associated data is spelled out as a byte array rather than an empty
            // collection expression, which is ambiguous between the two overloads.
            var noAssociatedData = Array.Empty<byte>();
            Assert.Throws<ArgumentException>(
                () => AesSiv.Encrypt([1, 2, 3], noAssociatedData, noAssociatedData));
        }
    }

}
