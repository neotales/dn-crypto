using System.Reflection;
using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{
    public class ChaCha20Salsa20RegressionTests
    {
        [Fact]
        public void ChaCha20_Split_Transform_Does_Not_Reuse_Keystream()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var whole = new byte[84];

            using (var chacha = ChaCha20.Create())
            {
                chacha.SkipXor = true;
                using var transform = chacha.CreateEncryptor(key, nonce);
                transform.TransformBlock(new byte[84], 0, 84, whole, 0);
            }

            var split = new byte[84];
            using (var chacha = ChaCha20.Create())
            {
                chacha.SkipXor = true;
                using var transform = chacha.CreateEncryptor(key, nonce);
                transform.TransformBlock(new byte[7], 0, 7, split, 0);
                transform.TransformBlock(new byte[13], 0, 13, split, 7);
                transform.TransformBlock(new byte[64], 0, 64, split, 20);
            }

            Assert.Equal(whole, split);
        }

        [Fact]
        public void ChaCha20_Split_Xor_Transform_Does_Not_Reuse_Keystream()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var plaintext = new byte[84];
            for (var index = 0; index < plaintext.Length; index++)
            {
                plaintext[index] = (byte)index;
            }

            var whole = new byte[plaintext.Length];
            using (var chacha = ChaCha20.Create())
            using (var transform = chacha.CreateEncryptor(key, nonce))
            {
                transform.TransformBlock(plaintext, 0, plaintext.Length, whole, 0);
            }

            var split = new byte[plaintext.Length];
            using (var chacha = ChaCha20.Create())
            using (var transform = chacha.CreateEncryptor(key, nonce))
            {
                transform.TransformBlock(plaintext, 0, 7, split, 0);
                transform.TransformBlock(plaintext, 7, 13, split, 7);
                transform.TransformBlock(plaintext, 20, 64, split, 20);
            }

            Assert.Equal(whole, split);
        }

        [Fact]
        public void Salsa20_Split_Transform_Does_Not_Reuse_Keystream()
        {
            var key = new byte[32];
            var nonce = new byte[8];
            var whole = new byte[84];

            using (var salsa = Salsa20.Create())
            {
                salsa.SkipXor = true;
                using var transform = salsa.CreateEncryptor(key, nonce);
                transform.TransformBlock(new byte[84], 0, 84, whole, 0);
            }

            var split = new byte[84];
            using (var salsa = Salsa20.Create())
            {
                salsa.SkipXor = true;
                using var transform = salsa.CreateEncryptor(key, nonce);
                transform.TransformBlock(new byte[7], 0, 7, split, 0);
                transform.TransformBlock(new byte[13], 0, 13, split, 7);
                transform.TransformBlock(new byte[64], 0, 64, split, 20);
            }

            Assert.Equal(whole, split);
        }

        [Fact]
        public void ChaCha20Csrng_Continues_Across_Calls()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var first = new byte[16];
            var second = new byte[16];
            var combined = new byte[32];

            using (var rng = new ChaCha20Csrng(key, nonce))
            {
                rng.GetBytes(first);
                rng.GetBytes(second);
            }

            using (var rng = new ChaCha20Csrng(key, nonce))
            {
                rng.GetBytes(combined);
            }

            Assert.NotEqual(first, second);
            Assert.Equal(combined[..16], first);
            Assert.Equal(combined[16..], second);
        }

        [Fact]
        public void Salsa20Csrng_Continues_Across_Calls()
        {
            var key = new byte[32];
            var nonce = new byte[8];
            var first = new byte[16];
            var second = new byte[16];
            var combined = new byte[32];

            using (var rng = new Salsa20Csrng(key, nonce))
            {
                rng.GetBytes(first);
                rng.GetBytes(second);
            }

            using (var rng = new Salsa20Csrng(key, nonce))
            {
                rng.GetBytes(combined);
            }

            Assert.NotEqual(first, second);
            Assert.Equal(combined[..16], first);
            Assert.Equal(combined[16..], second);
        }

        [Fact]
        public void ChaCha20_Rejects_Unsupported_Iv_Length()
        {
            using var chacha = ChaCha20.Create();

            Assert.Throws<ArgumentException>(
                () => chacha.CreateEncryptor(new byte[32], new byte[7]));
            Assert.Throws<ArgumentException>(
                () => chacha.CreateDecryptor(new byte[32], new byte[20]));
        }

        [Fact]
        public void ChaCha20_Rejects_Unsupported_Explicit_Key_Length()
        {
            using var chacha = ChaCha20.Create();

            Assert.Throws<CryptographicException>(
                () => chacha.CreateEncryptor(new byte[24], new byte[12]));
        }

        [Fact]
        public void Salsa20_Rejects_Unsupported_Explicit_Key_Length()
        {
            using var salsa = Salsa20.Create();

            Assert.Throws<CryptographicException>(
                () => salsa.CreateEncryptor(new byte[24], new byte[8]));
        }

        [Fact]
        public void ChaCha20_Rejects_Zero_Rounds()
        {
            using var chacha = ChaCha20.Create();

            Assert.Throws<ArgumentOutOfRangeException>(
                () => chacha.Rounds = (ChaChaRound)0);

            Assert.Throws<ArgumentOutOfRangeException>(
                () => ChaCha20Transform.AddXorRotate(
                    0,
                    new uint[16],
                    new uint[16],
                    new byte[64]));
        }

        [Fact]
        public void Salsa20_Rejects_Zero_Rounds()
        {
            using var salsa = Salsa20.Create();

            Assert.Throws<ArgumentOutOfRangeException>(
                () => salsa.Rounds = (SalsaRounds)0);

            Assert.Throws<ArgumentOutOfRangeException>(
                () => Salsa20Core.Permute(0, new uint[16], new uint[16]));
        }

        [Fact]
        public void ChaCha20_Twelve_Byte_Nonce_Counter_Does_Not_Touch_Nonce_Words()
        {
            var key = new byte[32];
            var nonce = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
            var state = ChaCha20Transform.CreateState(key, nonce, 0);
            state[12] = uint.MaxValue;
            var nonceWords = state[13..];
            var buffer = new uint[16];
            var output = new byte[64];

            var exhausted = ChaCha20Transform.AddXorRotate(
                20,
                state,
                buffer,
                output,
                counterWords: 1);

            Assert.True(exhausted);
            Assert.Equal((uint)0, state[12]);
            Assert.Equal(nonceWords, state[13..]);
        }

        [Fact]
        public void ChaCha20_Dispose_Clears_Keystream()
        {
            using var chacha = ChaCha20.Create();
            var transform = (ChaCha20Transform)chacha.CreateEncryptor(new byte[32], new byte[12]);
            transform.TransformBlock(new byte[1], 0, 1, new byte[1], 0);
            var bitSet = GetBitSet(transform, typeof(ChaCha20Transform));

            Assert.Contains(bitSet, value => value != 0);

            transform.Dispose();

            Assert.All(bitSet, value => Assert.Equal((byte)0, value));
        }

        [Fact]
        public void ChaCha20_Finalizer_Path_Clears_Keystream()
        {
            using var chacha = ChaCha20.Create();
            var transform = (ChaCha20Transform)chacha.CreateEncryptor(new byte[32], new byte[12]);
            transform.TransformBlock(new byte[1], 0, 1, new byte[1], 0);
            var bitSet = GetBitSet(transform, typeof(ChaCha20Transform));

            InvokeDispose(transform, typeof(ChaCha20Transform), disposing: false);

            Assert.All(bitSet, value => Assert.Equal((byte)0, value));
        }

        [Fact]
        public void Salsa20_Dispose_Clears_Keystream()
        {
            using var salsa = Salsa20.Create();
            using var transform = salsa.CreateEncryptor(new byte[32], new byte[8]);
            transform.TransformBlock(new byte[1], 0, 1, new byte[1], 0);
            var bitSet = GetBitSet(transform, transform.GetType());

            Assert.Contains(bitSet, value => value != 0);

            transform.Dispose();

            Assert.All(bitSet, value => Assert.Equal((byte)0, value));
        }

        [Fact]
        public void Salsa20_Finalizer_Path_Clears_Keystream()
        {
            using var salsa = Salsa20.Create();
            var transform = salsa.CreateEncryptor(new byte[32], new byte[8]);
            transform.TransformBlock(new byte[1], 0, 1, new byte[1], 0);
            var bitSet = GetBitSet(transform, transform.GetType());

            InvokeDispose(transform, transform.GetType(), disposing: false);

            Assert.All(bitSet, value => Assert.Equal((byte)0, value));
        }

        [Fact]
        public void ChaCha20_Transform_Rejects_Exhausted_Request_Before_Writing()
        {
            using var chacha = ChaCha20.Create();
            var transform = (ChaCha20Transform)chacha.CreateEncryptor(new byte[32], new byte[12]);
            var state = GetState(transform, typeof(ChaCha20Transform));
            state[12] = uint.MaxValue;

            var output = new byte[65];
            Array.Fill(output, (byte)0xA5);

            Assert.Throws<CryptographicException>(
                () => transform.TransformBlock(new byte[65], 0, 65, output, 0));
            Assert.All(output, value => Assert.Equal((byte)0xA5, value));

            transform.TransformBlock(new byte[64], 0, 64, new byte[64], 0);

            var lastByte = new byte[] { 0x5A };
            Assert.Throws<CryptographicException>(
                () => transform.TransformBlock(new byte[1], 0, 1, lastByte, 0));
            Assert.Equal((byte)0x5A, lastByte[0]);
        }

        [Fact]
        public void Salsa20_Transform_Rejects_Exhausted_Request_Before_Writing()
        {
            using var salsa = Salsa20.Create();
            var transform = salsa.CreateEncryptor(new byte[32], new byte[8]);
            var state = GetState(transform, transform.GetType());
            state[8] = uint.MaxValue;
            state[9] = uint.MaxValue;

            var output = new byte[65];
            Array.Fill(output, (byte)0xA5);

            Assert.Throws<CryptographicException>(
                () => transform.TransformBlock(new byte[65], 0, 65, output, 0));
            Assert.All(output, value => Assert.Equal((byte)0xA5, value));

            transform.TransformBlock(new byte[64], 0, 64, new byte[64], 0);

            var lastByte = new byte[] { 0x5A };
            Assert.Throws<CryptographicException>(
                () => transform.TransformBlock(new byte[1], 0, 1, lastByte, 0));
            Assert.Equal((byte)0x5A, lastByte[0]);
        }

        [Fact]
        public void ChaCha20StreamCipher_Rejects_Exhausted_Request_Before_Writing()
        {
            using var cipher = new ChaCha20StreamCipher(
                new byte[32],
                new byte[12],
                initialCounter: uint.MaxValue);

            var output = new byte[65];
            Array.Fill(output, (byte)0xA5);

            Assert.Throws<CryptographicException>(() => cipher.Transform(output));
            Assert.All(output, value => Assert.Equal((byte)0xA5, value));

            cipher.Transform(new byte[64]);

            var lastByte = new byte[] { 0x5A };
            Assert.Throws<CryptographicException>(() => cipher.Transform(lastByte));
            Assert.Equal((byte)0x5A, lastByte[0]);
        }

        [Fact]
        public void Salsa20StreamCipher_Rejects_Exhausted_Request_Before_Writing()
        {
            using var cipher = new Salsa20StreamCipher(
                new byte[32],
                new byte[8],
                initialCounter: ulong.MaxValue);

            var output = new byte[65];
            Array.Fill(output, (byte)0xA5);

            Assert.Throws<CryptographicException>(() => cipher.Transform(output));
            Assert.All(output, value => Assert.Equal((byte)0xA5, value));

            cipher.Transform(new byte[64]);

            var lastByte = new byte[] { 0x5A };
            Assert.Throws<CryptographicException>(() => cipher.Transform(lastByte));
            Assert.Equal((byte)0x5A, lastByte[0]);
        }

        [Fact]
        public void ChaCha20_Legacy_Transform_Matches_Stream_Cipher()
        {
            var key = new byte[32];
            var nonce = new byte[12];
            var plaintext = new byte[96];
            for (var index = 0; index < plaintext.Length; index++)
            {
                plaintext[index] = (byte)index;
            }

            var expected = plaintext.ToArray();
            using (var stream = new ChaCha20StreamCipher(key, nonce))
            {
                stream.Transform(expected);
            }

            var actual = new byte[plaintext.Length];
            using (var chacha = ChaCha20.Create())
            using (var transform = chacha.CreateEncryptor(key, nonce))
            {
                transform.TransformBlock(plaintext, 0, plaintext.Length, actual, 0);
            }

            Assert.Equal(expected, actual);
        }

        [Fact]
        public void Salsa20_Legacy_Transform_Matches_Stream_Cipher()
        {
            var key = new byte[32];
            var nonce = new byte[8];
            var plaintext = new byte[96];
            for (var index = 0; index < plaintext.Length; index++)
            {
                plaintext[index] = (byte)index;
            }

            var expected = plaintext.ToArray();
            using (var stream = new Salsa20StreamCipher(key, nonce))
            {
                stream.Transform(expected);
            }

            var actual = new byte[plaintext.Length];
            using (var salsa = Salsa20.Create())
            using (var transform = salsa.CreateEncryptor(key, nonce))
            {
                transform.TransformBlock(plaintext, 0, plaintext.Length, actual, 0);
            }

            Assert.Equal(expected, actual);
        }

        private static byte[] GetBitSet(object transform, Type type)
        {
            var field = type.GetField("bitSet", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(field);
            return (byte[])field.GetValue(transform)!;
        }

        private static uint[] GetState(object transform, Type type)
        {
            var field = type.GetField("state", BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(field);
            return (uint[])field.GetValue(transform)!;
        }

        private static void InvokeDispose(object transform, Type type, bool disposing)
        {
            var method = type.GetMethod(
                "Dispose",
                BindingFlags.NonPublic | BindingFlags.Instance,
                binder: null,
                [typeof(bool)],
                modifiers: null);
            Assert.NotNull(method);
            method.Invoke(transform, [disposing]);
        }
    }
}
