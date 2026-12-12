using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class Ed25519OperationsTests
    {
        [Fact]
        public void Sign_And_Verify_Match_Rfc8032_TestVectorOne()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var expectedPublicKey = Convert.FromHexString(
                "d75a980182b10ab7d54bfed3c964073a"
                + "0ee172f3daa62325af021a68f707511a");
            var expectedSignature = Convert.FromHexString(
                "e5564300c360ac729086e2cc806e828a"
                + "84877f1eb8e5d974d873e06522490155"
                + "5fb8821590a33bacc61e39701cf9b46b"
                + "d25bf5f0595bbe24655141438e7a100b");
            var publicKey = new byte[32];
            var signature = new byte[64];

            Ed25519Operations.GeneratePublicKey(seed, publicKey);
            Ed25519Operations.Sign([], seed, signature);

            Assert.Equal(expectedPublicKey, publicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(Ed25519Operations.Verify([], publicKey, signature));

            signature[0] ^= 1;
            Assert.False(Ed25519Operations.Verify([], publicKey, signature));
        }

        [Fact]
        public void Verify_Rejects_SmallOrder_Public_And_Nonce_Points()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var publicKey = new byte[32];
            var signature = new byte[64];

            Ed25519Operations.GeneratePublicKey(seed, publicKey);
            Ed25519Operations.Sign([], seed, signature);

            var identity = new byte[32];
            identity[0] = 1;
            Assert.False(Ed25519Operations.Verify([], identity, signature));

            identity.CopyTo(signature, 0);
            Assert.False(Ed25519Operations.Verify([], publicKey, signature));
        }

        [Fact]
        public void DigitalSignature_Matches_Rfc8032_TestVectorTwo()
        {
            var seed = Convert.FromHexString(
                "4ccd089b28ff96da9db6c346ec114e0f"
                + "5b8a319f35aba624da8cf6ed4fb8a6fb");
            var expectedPublicKey = Convert.FromHexString(
                "3d4017c3e843895a92b70aa74d1b7ebc"
                + "9c982ccf2ec4968cc0cd55f12af4660c");
            var expectedSignature = Convert.FromHexString(
                "92a009a9f0d4cab8720e820b5f642540"
                + "a2b27b5416503f8fb3762223ebdb69da"
                + "085ac1e43e15996e458f3613d0f11d8c"
                + "387b2eaeb4302aeeb00d291612bb0c00");
            var publicKey = new byte[32];
            var signature = new byte[64];

            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, [0x72], seed, signature);

            Assert.Equal(expectedPublicKey, publicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, [0x72], publicKey, signature));
        }

        [Fact]
        public void DigitalSignature_Matches_Rfc8032_TestVectorThree()
        {
            var seed = Convert.FromHexString(
                "c5aa8df43f9f837bedb7442f31dcb7b1"
                + "66d38535076f094b85ce3a2e0b4458f7");
            var expectedPublicKey = Convert.FromHexString(
                "fc51cd8e6218a1a38da47ed00230f058"
                + "0816ed13ba3303ac5deb911548908025");
            var expectedSignature = Convert.FromHexString(
                "6291d657deec24024827e69c3abe01a3"
                + "0ce548a284743a445e3680d7db5ac3ac"
                + "18ff9b538d16f290ae67f760984dc659"
                + "4a7c15e9716ed28dc027beceea1ec40a");
            var publicKey = new byte[32];
            var signature = new byte[64];

            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, [0xaf, 0x82], seed, signature);

            Assert.Equal(expectedPublicKey, publicKey);
            Assert.Equal(expectedSignature, signature);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, [0xaf, 0x82], publicKey, signature));
        }

        [Fact]
        public void DigitalSignature_GeneratedKey_Signs_And_Verifies()
        {
            var privateKey = new byte[DigitalSignature.GetPrivateKeySize(
                DigitalSignatureAlgorithm.Ed25519)];
            var publicKey = new byte[DigitalSignature.GetPublicKeySize(
                DigitalSignatureAlgorithm.Ed25519)];
            var signature = new byte[DigitalSignature.GetSignatureSize(
                DigitalSignatureAlgorithm.Ed25519)];
            var message = "shared signature API"u8;

            try
            {
                DigitalSignature.GeneratePrivateKey(DigitalSignatureAlgorithm.Ed25519, privateKey);
                DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, privateKey, publicKey);
                DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, privateKey, signature);

                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKey);
            }
        }
    }

}
