namespace Neotales.Crypto.Tests
{

    public class KeyAgreementTests
    {
        [Fact]
        public void X25519_Derives_Rfc7748_Key_Agreement_Vector()
        {
            var alicePrivateKey = Convert.FromHexString(
                "77076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C2A");
            var alicePublicKey = Convert.FromHexString(
                "8520F0098930A754748B7DDCB43EF75A0DBF3A0D26381AF4EBA4A98EAA9B4E6A");
            var bobPrivateKey = Convert.FromHexString(
                "5DAB087E624A8A4B79E17F8B83800EE66F3BB1292618B6FD1C2F8B27FF88E0EB");
            var bobPublicKey = Convert.FromHexString(
                "DE9EDB7D7B7DC1B4D35B61C2ECE435373F8343C85B78674DADFC7E146F882B4F");
            var expected = Convert.FromHexString(
                "4A5D9D5BA4CE2DE1728E3BF480350F25E07E21C947D19E3376F09B3C1E161742");
            Span<byte> aliceSharedSecret = stackalloc byte[32];
            Span<byte> bobSharedSecret = stackalloc byte[32];

            KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, alicePrivateKey, aliceSharedSecret);
            Assert.Equal(alicePublicKey, aliceSharedSecret.ToArray());
            KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, bobPrivateKey, bobSharedSecret);
            Assert.Equal(bobPublicKey, bobSharedSecret.ToArray());

            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, alicePrivateKey, bobPublicKey, aliceSharedSecret));
            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, bobPrivateKey, alicePublicKey, bobSharedSecret));
            Assert.Equal(expected, aliceSharedSecret.ToArray());
            Assert.Equal(expected, bobSharedSecret.ToArray());
        }

        [Fact]
        public void X25519_Generates_Caller_Owned_Private_Key()
        {
            Span<byte> privateKey = stackalloc byte[32];
            Span<byte> publicKey = stackalloc byte[32];

            KeyAgreement.GeneratePrivateKey(KeyAgreementAlgorithm.X25519, privateKey);
            KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, privateKey, publicKey);

            Assert.NotEqual(new byte[32], privateKey.ToArray());
            Assert.NotEqual(new byte[32], publicKey.ToArray());
        }

        [Fact]
        public void X25519_Rejects_Invalid_Lengths_And_AllZero_Secret()
        {
            Span<byte> output = stackalloc byte[32];

            Assert.Throws<ArgumentException>(() => KeyAgreement.GeneratePrivateKey(KeyAgreementAlgorithm.X25519, new byte[31]));
            Assert.Throws<ArgumentException>(() => KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, new byte[31], new byte[32]));
            Assert.False(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, new byte[32], new byte[32], output));
            Assert.Equal(new byte[32], output.ToArray());
        }

        [Fact]
        public void X25519_Derivation_Does_Not_Allocate_After_Warmup()
        {
            var privateKey = Convert.FromHexString(
                "77076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C2A");
            var peerPublicKey = Convert.FromHexString(
                "DE9EDB7D7B7DC1B4D35B61C2ECE435373F8343C85B78674DADFC7E146F882B4F");
            Span<byte> output = stackalloc byte[32];

            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, privateKey, peerPublicKey, output));

            var allocatedBefore = GC.GetAllocatedBytesForCurrentThread();

            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, privateKey, peerPublicKey, output));

            var allocatedAfter = GC.GetAllocatedBytesForCurrentThread();
            Assert.Equal(allocatedBefore, allocatedAfter);
        }
    }

}
