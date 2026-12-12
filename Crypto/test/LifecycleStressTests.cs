
namespace Neotales.Crypto.Tests
{

    public class LifecycleStressTests
    {
        private const int CycleCount = 256;

        [Fact]
        public void StreamCiphers_RepeatedDispose_IsIdempotent()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var counter = new byte[16];
            var payload = new byte[64];

            for (var cycle = 0; cycle < CycleCount; cycle++)
            {
                using var chacha = new ChaCha20StreamCipher(key, nonce);
                using var aesCtr = new AesCtrStreamCipher(key.AsSpan(0, 16), counter);
                chacha.Transform(payload);
                aesCtr.Transform(payload);
                chacha.Dispose();
                aesCtr.Dispose();

                Assert.Throws<ObjectDisposedException>(() => chacha.Transform(payload));
                Assert.Throws<ObjectDisposedException>(() => aesCtr.Transform(payload));
            }
        }

        [Fact]
        public void Csrng_RepeatedDispose_RejectsFurtherUse()
        {
            for (var cycle = 0; cycle < CycleCount; cycle++)
            {
                using var rng = new Csrng();
                _ = rng.NextBytes(16);
                rng.Dispose();
                rng.Dispose();

                Assert.Throws<ObjectDisposedException>(() => rng.NextBytes(16));
            }
        }

        [Fact]
        public void MemoryProtectedBytes_RepeatedDispose_ClearsAccess()
        {
            var secret = "dummy-lifecycle-secret"u8.ToArray();

            for (var cycle = 0; cycle < CycleCount; cycle++)
            {
                using var protectedBytes = new MemoryProtectedBytes(secret);
                Assert.Equal(secret, protectedBytes.ToArray());
                protectedBytes.Dispose();
                protectedBytes.Dispose();

                Assert.Throws<ObjectDisposedException>(protectedBytes.ToArray);
            }
        }

        [Fact]
        public void SensitiveBuffer_RepeatedRentAndDispose_ReturnsToPool()
        {
            for (var cycle = 0; cycle < CycleCount; cycle++)
            {
                using var buffer = SensitiveBuffer.Rent(4096);
                buffer.Span.Fill((byte)cycle);
                buffer.Dispose();
                buffer.Dispose();

                Assert.Throws<ObjectDisposedException>(() => _ = buffer.Span.ToArray());
            }
        }

        [Fact]
        public void SensitiveBuffer_ConcurrentRent_DoesNotExhaustSharedPool()
        {
            Parallel.For(
                0,
                64,
                _ =>
            {
                using var buffer = SensitiveBuffer.Rent(8192);
                buffer.Span.Clear();
            });
        }

        [Fact]
        public void Ed25519_SignAndVerify_AreSafeUnderConcurrentUse()
        {
            var seed = Convert.FromHexString(
                "9d61b19deffd5a60ba844af492ec2cc4"
                + "4449c5697b326919703bac031cae7f60");
            var publicKey = new byte[32];
            DigitalSignature.GeneratePublicKey(DigitalSignatureAlgorithm.Ed25519, seed, publicKey);

            Parallel.For(
                0,
                64,
                index =>
            {
                var message = new byte[] { (byte)index };
                var signature = new byte[64];
                DigitalSignature.Sign(DigitalSignatureAlgorithm.Ed25519, message, seed, signature);
                Assert.True(DigitalSignature.Verify(DigitalSignatureAlgorithm.Ed25519, message, publicKey, signature));
            });
        }

        [Fact]
        public void Scrypt_CancelledDuringRepeatedAttempts_DoesNotRetainWork()
        {
            var password = "dummy-lifecycle"u8.ToArray();
            var salt = "0123456789abcdef"u8.ToArray();

            var parameters = new ScryptParameters
            {
                Cost = 16,
                BlockSize = 1,
                Parallelization = 1,
            };

            for (var cycle = 0; cycle < 32; cycle++)
            {
                using var cancellation = new CancellationTokenSource();
                cancellation.Cancel();

                Assert.Throws<OperationCanceledException>(() =>
                    Scrypt.DeriveKey(password, salt, 32, parameters, cancellation.Token));
            }
        }
    }

}
