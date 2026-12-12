using System.Diagnostics;

namespace Neotales.Crypto.Tests
{

    public class OperationBaselineTests
    {
        [Fact]
        public void Ed25519_SignAndVerify_StayWithinAllocationBudget()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var publicKey = new byte[32];
            var signature = new byte[64];
            var message = "baseline"u8.ToArray();
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, seed, signature);
            Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature));

            var before = GC.GetAllocatedBytesForCurrentThread();
            DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, seed, signature);
            var verified = DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(verified);
            Assert.True(allocated <= 4 * 1024, $"Ed25519 sign/verify allocated {allocated} bytes.");
        }

        [Fact]
        public void X25519_Agreement_StaysWithinAllocationBudget()
        {
            var alicePrivate = new byte[32];
            var bobPrivate = new byte[32];
            var alicePublic = new byte[32];
            var bobPublic = new byte[32];
            var shared = new byte[32];
            alicePrivate[0] = 1;
            bobPrivate[0] = 2;
            KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, alicePrivate, alicePublic);
            KeyAgreement.DerivePublicKey(KeyAgreementAlgorithm.X25519, bobPrivate, bobPublic);
            Assert.True(KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, alicePrivate, bobPublic, shared));

            var before = GC.GetAllocatedBytesForCurrentThread();
            var accepted = KeyAgreement.TryDeriveSharedSecret(KeyAgreementAlgorithm.X25519, alicePrivate, bobPublic, shared);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(accepted);
            Assert.True(allocated <= 4 * 1024, $"X25519 agreement allocated {allocated} bytes.");
        }

        [Fact]
        public void StreamCiphers_StayWithinAllocationBudget()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var counter = new byte[16];
            var payload = new byte[1024];
            using var chacha = new ChaCha20StreamCipher(key, nonce);
            using var aesCtr = new AesCtrStreamCipher(key.AsSpan(0, 16), counter);
            chacha.Transform(payload);
            aesCtr.Transform(payload);

            var before = GC.GetAllocatedBytesForCurrentThread();
            chacha.Transform(payload);
            aesCtr.Transform(payload);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(allocated <= 1024, $"Stream transforms allocated {allocated} bytes.");
        }

        [Fact]
        public void Aead_SpanEncryptDecrypt_StaysWithinAllocationBudget()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var plaintext = new byte[256];
            var ciphertext = new byte[256];
            var tag = new byte[AeadCipher.TagSizeInBytes];
            var recovered = new byte[256];
            key[0] = 7;
            plaintext[3] = 9;
            AeadCipher.Encrypt(AeadAlgorithm.ChaCha20Poly1305, key, nonce, plaintext, default, ciphertext, tag);
            Assert.True(AeadCipher.TryDecrypt(
                AeadAlgorithm.ChaCha20Poly1305,
                key,
                nonce,
                Concatenate(ciphertext, tag),
                default,
                recovered));

            var packed = Concatenate(ciphertext, tag);
            var before = GC.GetAllocatedBytesForCurrentThread();
            AeadCipher.Encrypt(AeadAlgorithm.ChaCha20Poly1305, key, nonce, plaintext, default, ciphertext, tag);
            var accepted = AeadCipher.TryDecrypt(AeadAlgorithm.ChaCha20Poly1305, key, nonce, packed, default, recovered);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.True(accepted);
            Assert.True(allocated <= 4 * 1024, $"AEAD span encrypt/decrypt allocated {allocated} bytes.");
        }

        [Fact]
        public void MemoryProtectedBytes_CopyToSpan_StaysWithinAllocationBudget()
        {
            var secret = new byte[128];
            secret[1] = 4;
            using var protectedBytes = new MemoryProtectedBytes(secret);
            var destination = new byte[128];
            protectedBytes.CopyTo(destination);

            var before = GC.GetAllocatedBytesForCurrentThread();
            protectedBytes.CopyTo(destination.AsSpan());
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(secret, destination);
            Assert.True(allocated <= 8 * 1024, $"MemoryProtectedBytes.CopyTo allocated {allocated} bytes.");
        }

        [Fact]
        public void PemCodec_RoundTrip_StaysWithinAllocationBudget()
        {
            var der = Convert.FromHexString("3003020101");
            var pem = PemCodec.Encode("TEST DATA", der);
            _ = PemCodec.DecodeDer(pem, "TEST DATA");

            var before = GC.GetAllocatedBytesForCurrentThread();
            var encoded = PemCodec.Encode("TEST DATA", der);
            var decoded = PemCodec.DecodeDer(encoded, "TEST DATA");
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(der, decoded);
            Assert.True(allocated <= 8 * 1024, $"PEM round-trip allocated {allocated} bytes.");
        }

        [Fact]
        public void Ed25519_Verify_CompletesWithinConservativeTimeBound()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var publicKey = new byte[32];
            var signature = new byte[64];
            var message = "throughput"u8.ToArray();
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);
            DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, seed, signature);

            var watch = Stopwatch.StartNew();
            const int iterations = 32;
            for (var index = 0; index < iterations; index++)
            {
                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature));
            }

            watch.Stop();
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"32 Ed25519 verifies took {watch.Elapsed}.");
        }

        private static byte[] Concatenate(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
        {
            var combined = new byte[left.Length + right.Length];
            left.CopyTo(combined);
            right.CopyTo(combined.AsSpan(left.Length));
            return combined;
        }
    }

}
