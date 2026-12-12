namespace Neotales.Crypto.Tests
{

    public class X25519InteropTests
    {
        [Fact]
        public void DeriveSharedSecret_Matches_Rfc7748_Section_5_2()
        {
            var scalar = Convert.FromHexString(
                "a546e36bf0527c9d3b16154b82465edd"
                + "62144c0ac1fc5a18506a2244ba449ac4");
            var uCoordinate = Convert.FromHexString(
                "e6db6867583030db3594c1a424b15f7c"
                + "726624ec26b3353b10a903a6d0ab1c4c");
            var expected = Convert.FromHexString(
                "c3da55379de9c6908e94ea4df28d084f"
                + "32eccf03491c71f754b4075577a28552");
            var destination = new byte[32];

            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, scalar, uCoordinate, destination));
            Assert.Equal(expected, destination);
        }

        [Fact]
        public void TryDeriveSharedSecret_Rejects_Small_Order_Peer_Keys()
        {
            var privateKey = Convert.FromHexString(
                "77076D0A7318A57D3C16C17251B26645DF4C2F87EBC0992AB177FBA51DB92C2A");
            var destination = Enumerable.Repeat((byte)0xa5, 32).ToArray();
            var identity = new byte[32];

            Assert.False(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, privateKey, identity, destination));
            Assert.Equal(new byte[32], destination);
        }
    }

}
