using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides the Streamlined NTRU Prime 761 KEM used by OpenSSH and RFC 9941.
    /// </summary>
    public static class Sntrup761
    {
        /// <summary>Gets the sntrup761 public-key size in bytes.</summary>
        public const int PublicKeySizeInBytes = 1158;

        /// <summary>Gets the sntrup761 secret-key size in bytes.</summary>
        public const int SecretKeySizeInBytes = 1763;

        /// <summary>Gets the sntrup761 ciphertext size in bytes.</summary>
        public const int CiphertextSizeInBytes = 1039;

        /// <summary>Gets the sntrup761 shared-secret size in bytes.</summary>
        public const int SharedSecretSizeInBytes = 32;

        private const int PolynomialDegree = 761;
        private const int Modulus = 4591;
        private const int ModulusHalf = (Modulus - 1) / 2;
        private const int ShortWeight = 286;
        private const int SmallEncodingSize = (PolynomialDegree + 3) / 4;
        private const int RoundedEncodingSize = 1007;
        private const int HashSizeInBytes = 32;
        private const int SecretPolynomialsSize = SmallEncodingSize * 2;

        /// <summary>
        /// Generates an sntrup761 key pair into caller-owned buffers.
        /// </summary>
        /// <param name="publicKey">A span of 1158 bytes to write the public key into.</param>
        /// <param name="secretKey">A span of 1763 bytes to write the secret key into.</param>
        public static void GenerateKeyPair(
            Span<byte> publicKey,
            Span<byte> secretKey)
        {
            GenerateKeyPair(publicKey, secretKey, RandomNumberGenerator.Fill);
        }

        /// <summary>
        /// Encapsulates a shared secret against an sntrup761 public key.
        /// </summary>
        /// <param name="publicKey">The recipient's 1158 byte public key.</param>
        /// <param name="ciphertext">A span of 1039 bytes to write the ciphertext into.</param>
        /// <param name="sharedSecret">A span of 32 bytes to write the shared secret into.</param>
        public static void Encapsulate(
            ReadOnlySpan<byte> publicKey,
            Span<byte> ciphertext,
            Span<byte> sharedSecret)
        {
            Encapsulate(publicKey, ciphertext, sharedSecret, RandomNumberGenerator.Fill);
        }

        /// <summary>
        /// Decapsulates an sntrup761 ciphertext and produces a shared secret.
        /// </summary>
        /// <param name="ciphertext">The 1039 byte ciphertext to decapsulate.</param>
        /// <param name="secretKey">The 1763 byte secret key that matches the public key sent to.</param>
        /// <param name="sharedSecret">A span of 32 bytes to write the shared secret into.</param>
        public static void Decapsulate(
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> secretKey,
            Span<byte> sharedSecret)
        {
            ValidateDecapsulationLengths(ciphertext, secretKey, sharedSecret);
            DecapsulateCore(ciphertext, secretKey, sharedSecret);
        }

        /// <summary>
        /// Generates an sntrup761 key pair into caller-owned buffers.
        /// </summary>
        /// <param name="publicKey">A 1158 byte buffer to receive the public key.</param>
        /// <param name="secretKey">A 1763 byte buffer to receive the secret key.</param>
        /// <param name="random">
        /// The randomness source, called with a span to fill. It is a delegate rather
        /// than a direct call to the platform generator so that a test can supply
        /// deterministic bytes and so that a host with its own entropy source can supply
        /// those instead.
        /// </param>
        /// <remarks>
        /// Nothing is allocated internally that outlives the call, and the secret key
        /// lands directly in the caller's buffer. The caller is the one that zeroes it.
        /// </remarks>
        internal static void GenerateKeyPair(
            Span<byte> publicKey,
            Span<byte> secretKey,
            Action<Span<byte>> random)
        {
            ArgumentNullException.ThrowIfNull(random);
            if (publicKey.Length != PublicKeySizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 public key must be 1158 bytes.",
                    nameof(publicKey));
            }

            if (secretKey.Length != SecretKeySizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 secret key must be 1763 bytes.",
                    nameof(secretKey));
            }

            GenerateKeyPairCore(publicKey, secretKey, random);
        }

        /// <summary>
        /// Encapsulates to a public key, producing a ciphertext and a shared secret.
        /// </summary>
        /// <param name="publicKey">The recipient's 1158 byte public key.</param>
        /// <param name="ciphertext">A 1039 byte buffer to receive the ciphertext.</param>
        /// <param name="sharedSecret">A 32 byte buffer to receive the shared secret.</param>
        /// <param name="random">The randomness source, called with a span to fill.</param>
        internal static void Encapsulate(
            ReadOnlySpan<byte> publicKey,
            Span<byte> ciphertext,
            Span<byte> sharedSecret,
            Action<Span<byte>> random)
        {
            ArgumentNullException.ThrowIfNull(random);
            ValidateEncapsulationLengths(publicKey, ciphertext, sharedSecret);
            EncapsulateCore(publicKey, ciphertext, sharedSecret, random);
        }

        private static void GenerateKeyPairCore(
            Span<byte> publicKey,
            Span<byte> secretKey,
            Action<Span<byte>> random)
        {
            short[] h = new short[PolynomialDegree];
            sbyte[] f = new sbyte[PolynomialDegree];
            sbyte[] inverse = new sbyte[PolynomialDegree];

            try
            {
                GenerateCorePolynomials(h, f, inverse, random);
                RqEncode(publicKey, h);
                SmallEncode(secretKey[..SmallEncodingSize], f);
                SmallEncode(secretKey.Slice(SmallEncodingSize, SmallEncodingSize), inverse);
                publicKey.CopyTo(secretKey.Slice(SecretPolynomialsSize, PublicKeySizeInBytes));
                random(secretKey.Slice(
                    SecretPolynomialsSize + PublicKeySizeInBytes,
                    SmallEncodingSize));
                HashPrefix(
                    secretKey.Slice(
                        SecretPolynomialsSize + PublicKeySizeInBytes + SmallEncodingSize,
                        HashSizeInBytes),
                    4,
                    publicKey);
            }
            finally
            {
                Clear(h);
                Clear(f);
                Clear(inverse);
            }
        }

        private static void EncapsulateCore(
            ReadOnlySpan<byte> publicKey,
            Span<byte> ciphertext,
            Span<byte> sharedSecret,
            Action<Span<byte>> random)
        {
            Span<byte> cache = stackalloc byte[HashSizeInBytes];
            Span<byte> encoded = stackalloc byte[SmallEncodingSize];
            sbyte[] r = new sbyte[PolynomialDegree];

            try
            {
                HashPrefix(cache, 4, publicKey);
                ShortRandom(r, random);
                Hide(ciphertext, encoded, r, publicKey, cache);
                HashSession(sharedSecret, 1, encoded, ciphertext);
            }
            finally
            {
                Clear(r);
            }
        }

        private static void DecapsulateCore(
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> secretKey,
            Span<byte> sharedSecret)
        {
            sbyte[] f = new sbyte[PolynomialDegree];
            sbyte[] inverse = new sbyte[PolynomialDegree];
            sbyte[] r = new sbyte[PolynomialDegree];
            short[] c = new short[PolynomialDegree];
            Span<byte> encoded = stackalloc byte[SmallEncodingSize];
            Span<byte> regenerated = stackalloc byte[CiphertextSizeInBytes];
            var publicKey = secretKey.Slice(
                SecretPolynomialsSize,
                PublicKeySizeInBytes);
            var cache = secretKey.Slice(
                SecretPolynomialsSize + PublicKeySizeInBytes + SmallEncodingSize,
                HashSizeInBytes);
            var rho = secretKey.Slice(
                SecretPolynomialsSize + PublicKeySizeInBytes,
                SmallEncodingSize);

            try
            {
                SmallDecode(f, secretKey[..SmallEncodingSize]);
                SmallDecode(
                    inverse,
                    secretKey.Slice(SmallEncodingSize, SmallEncodingSize));
                RoundedDecode(c, ciphertext[..RoundedEncodingSize]);
                Decrypt(r, c, f, inverse);
                Hide(regenerated, encoded, r, publicKey, cache);

                var mask = CiphertextDifferenceMask(ciphertext, regenerated);
                for (var index = 0; index < encoded.Length; index++)
                {
                    encoded[index] ^= (byte)(mask & (encoded[index] ^ rho[index]));
                }

                HashSession(sharedSecret, 1 + mask, encoded, ciphertext);
            }
            finally
            {
                Clear(f);
                Clear(inverse);
                Clear(r);
                Clear(c);
            }
        }

        private static void ValidateEncapsulationLengths(
            ReadOnlySpan<byte> publicKeyOrCiphertext,
            ReadOnlySpan<byte> secretKeyOrCiphertext,
            Span<byte> sharedSecret)
        {
            if (publicKeyOrCiphertext.Length != PublicKeySizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 public key must be 1158 bytes.",
                    nameof(publicKeyOrCiphertext));
            }

            if (secretKeyOrCiphertext.Length != CiphertextSizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 ciphertext must be 1039 bytes.",
                    nameof(secretKeyOrCiphertext));
            }

            if (sharedSecret.Length != SharedSecretSizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 shared secret must be 32 bytes.",
                    nameof(sharedSecret));
            }
        }

        private static void ValidateDecapsulationLengths(
            ReadOnlySpan<byte> ciphertext,
            ReadOnlySpan<byte> secretKey,
            Span<byte> sharedSecret)
        {
            if (ciphertext.Length != CiphertextSizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 ciphertext must be 1039 bytes.",
                    nameof(ciphertext));
            }

            if (secretKey.Length != SecretKeySizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 secret key must be 1763 bytes.",
                    nameof(secretKey));
            }

            if (sharedSecret.Length != SharedSecretSizeInBytes)
            {
                throw new ArgumentException(
                    "The sntrup761 shared secret must be 32 bytes.",
                    nameof(sharedSecret));
            }
        }

        private static void GenerateCorePolynomials(
            short[] h,
            sbyte[] f,
            sbyte[] inverse,
            Action<Span<byte>> random)
        {
            sbyte[] g = new sbyte[PolynomialDegree];

            try
            {
                do
                {
                    SmallRandom(g, random);
                }
                while (R3Reciprocal(inverse, g) != 0);

                ShortRandom(f, random);
                short[] inverseInRq = new short[PolynomialDegree];
                try
                {
                    RqReciprocal3(inverseInRq, f);
                    RqMultiplySmall(h, inverseInRq, g);
                }
                finally
                {
                    Clear(inverseInRq);
                }
            }
            finally
            {
                Clear(g);
            }
        }

        private static void SmallRandom(
            sbyte[] destination,
            Action<Span<byte>> random)
        {
            for (var index = 0; index < destination.Length; index++)
            {
                var value = RandomUInt32(random);
                value = unchecked((value & 0x3fffffffU) * 3U);
                destination[index] = unchecked((sbyte)((int)(value >> 30) - 1));
            }
        }

        private static void ShortRandom(
            sbyte[] destination,
            Action<Span<byte>> random)
        {
            uint[] values = new uint[PolynomialDegree];
            try
            {
                for (var index = 0; index < values.Length; index++)
                {
                    values[index] = RandomUInt32(random);
                }

                ShortFromList(destination, values);
            }
            finally
            {
                Array.Clear(values);
            }
        }

        private static uint RandomUInt32(Action<Span<byte>> random)
        {
            Span<byte> bytes = stackalloc byte[4];
            random(bytes);
            return BinaryPrimitives.ReadUInt32LittleEndian(bytes);
        }

        private static void ShortFromList(sbyte[] destination, ReadOnlySpan<uint> values)
        {
            uint[] sorted = new uint[PolynomialDegree];
            try
            {
                for (var index = 0; index < PolynomialDegree; index++)
                {
                    sorted[index] = index < ShortWeight
                        ? values[index] & 0xFFFFFFFEU
                        : (values[index] & 0xFFFFFFFDU) | 1U;
                }

                Sort(destination, sorted);
                for (var index = 0; index < destination.Length; index++)
                {
                    destination[index] = unchecked((sbyte)((int)(sorted[index] & 3U) - 1));
                }
            }
            finally
            {
                Array.Clear(sorted);
            }
        }

        private static void Sort(sbyte[] destination, Span<uint> values)
        {
            var top = 1;
            while (top < values.Length - top)
            {
                top <<= 1;
            }

            for (var p = top; p > 0; p >>= 1)
            {
                for (var i = 0; i < values.Length - p; i++)
                {
                    if ((i & p) == 0)
                    {
                        var pair = MinMax(values[i], values[i + p]);
                        values[i] = pair.first;
                        values[i + p] = pair.second;
                    }
                }

                for (var q = top; q > p; q >>= 1)
                {
                    for (var i = 0; i < values.Length - q; i++)
                    {
                        if ((i & p) == 0)
                        {
                            var pair = MinMax(values[i + p], values[i + q]);
                            values[i + p] = pair.first;
                            values[i + q] = pair.second;
                        }
                    }
                }
            }
        }

        private static (uint first, uint second) MinMax(uint x, uint y)
        {
            var xy = x ^ y;
            var c = unchecked(y - x);
            c ^= xy & (c ^ y ^ 0x80000000U);
            c >>= 31;
            c = unchecked(0U - c);
            c &= xy;
            return (x ^ c, y ^ c);
        }

        private static void R3Multiply(
            sbyte[] destination,
            ReadOnlySpan<sbyte> left,
            ReadOnlySpan<sbyte> right)
        {
            var product = new sbyte[(PolynomialDegree * 2) - 1];
            try
            {
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    sbyte result = 0;
                    for (var j = 0; j <= i; j++)
                    {
                        result = F3Freeze(unchecked((short)(result + (left[j] * right[i - j]))));
                    }

                    product[i] = result;
                }

                for (var i = PolynomialDegree; i < product.Length; i++)
                {
                    sbyte result = 0;
                    for (var j = i - PolynomialDegree + 1; j < PolynomialDegree; j++)
                    {
                        result = F3Freeze(unchecked((short)(result + (left[j] * right[i - j]))));
                    }

                    product[i] = result;
                }

                for (var i = product.Length - 1; i >= PolynomialDegree; i--)
                {
                    product[i - PolynomialDegree] = F3Freeze(unchecked((short)(
                        product[i - PolynomialDegree] + product[i])));
                    product[i - PolynomialDegree + 1] = F3Freeze(unchecked((short)(
                        product[i - PolynomialDegree + 1] + product[i])));
                }

                for (var i = 0; i < destination.Length; i++)
                {
                    destination[i] = product[i];
                }
            }
            finally
            {
                Array.Clear(product);
            }
        }

        private static int R3Reciprocal(sbyte[] destination, ReadOnlySpan<sbyte> input)
        {
            var f = new sbyte[PolynomialDegree + 1];
            var g = new sbyte[PolynomialDegree + 1];
            var v = new sbyte[PolynomialDegree + 1];
            var r = new sbyte[PolynomialDegree + 1];
            var delta = 1;

            try
            {
                r[0] = 1;
                f[0] = 1;
                f[PolynomialDegree - 1] = -1;
                f[PolynomialDegree] = -1;
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    g[PolynomialDegree - 1 - i] = input[i];
                }

                for (var loop = 0; loop < (2 * PolynomialDegree) - 1; loop++)
                {
                    for (var i = PolynomialDegree; i > 0; i--)
                    {
                        v[i] = v[i - 1];
                    }

                    v[0] = 0;
                    var sign = -g[0] * f[0];
                    var swap = NegativeMask(unchecked((short)-delta)) &
                        NonZeroMask(g[0]);
                    delta ^= swap & (delta ^ -delta);
                    delta++;

                    for (var i = 0; i <= PolynomialDegree; i++)
                    {
                        var t = swap & (f[i] ^ g[i]);
                        f[i] = unchecked((sbyte)(f[i] ^ t));
                        g[i] = unchecked((sbyte)(g[i] ^ t));
                        t = swap & (v[i] ^ r[i]);
                        v[i] = unchecked((sbyte)(v[i] ^ t));
                        r[i] = unchecked((sbyte)(r[i] ^ t));
                    }

                    for (var i = 0; i <= PolynomialDegree; i++)
                    {
                        g[i] = F3Freeze(unchecked((short)(g[i] + (sign * f[i]))));
                        r[i] = F3Freeze(unchecked((short)(r[i] + (sign * v[i]))));
                    }

                    for (var i = 0; i < PolynomialDegree; i++)
                    {
                        g[i] = g[i + 1];
                    }

                    g[PolynomialDegree] = 0;
                }

                var finalSign = f[0];
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    destination[i] = unchecked((sbyte)(finalSign * v[PolynomialDegree - 1 - i]));
                }

                return NonZeroMask(unchecked((short)delta));
            }
            finally
            {
                Array.Clear(f);
                Array.Clear(g);
                Array.Clear(v);
                Array.Clear(r);
            }
        }

        private static void RqMultiplySmall(
            short[] destination,
            ReadOnlySpan<short> left,
            ReadOnlySpan<sbyte> right)
        {
            var product = new short[(PolynomialDegree * 2) - 1];
            try
            {
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    short result = 0;
                    for (var j = 0; j <= i; j++)
                    {
                        result = FqFreeze(result + (left[j] * right[i - j]));
                    }

                    product[i] = result;
                }

                for (var i = PolynomialDegree; i < product.Length; i++)
                {
                    short result = 0;
                    for (var j = i - PolynomialDegree + 1; j < PolynomialDegree; j++)
                    {
                        result = FqFreeze(result + (left[j] * right[i - j]));
                    }

                    product[i] = result;
                }

                for (var i = product.Length - 1; i >= PolynomialDegree; i--)
                {
                    product[i - PolynomialDegree] = FqFreeze(unchecked((short)(
                        product[i - PolynomialDegree] + product[i])));
                    product[i - PolynomialDegree + 1] = FqFreeze(unchecked((short)(
                        product[i - PolynomialDegree + 1] + product[i])));
                }

                for (var i = 0; i < destination.Length; i++)
                {
                    destination[i] = product[i];
                }
            }
            finally
            {
                Array.Clear(product);
            }
        }

        private static void RqMultiply3(short[] destination, ReadOnlySpan<short> input)
        {
            for (var index = 0; index < destination.Length; index++)
            {
                destination[index] = FqFreeze(3 * input[index]);
            }
        }

        private static void RqReciprocal3(short[] destination, ReadOnlySpan<sbyte> input)
        {
            var f = new short[PolynomialDegree + 1];
            var g = new short[PolynomialDegree + 1];
            var v = new short[PolynomialDegree + 1];
            var r = new short[PolynomialDegree + 1];
            var delta = 1;

            try
            {
                r[0] = FqRecip(3);
                f[0] = 1;
                f[PolynomialDegree - 1] = -1;
                f[PolynomialDegree] = -1;
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    g[PolynomialDegree - 1 - i] = input[i];
                }

                for (var loop = 0; loop < (2 * PolynomialDegree) - 1; loop++)
                {
                    for (var i = PolynomialDegree; i > 0; i--)
                    {
                        v[i] = v[i - 1];
                    }

                    v[0] = 0;
                    var swap = NegativeMask(unchecked((short)-delta)) &
                        NonZeroMask(unchecked((short)g[0]));
                    delta ^= swap & (delta ^ -delta);
                    delta++;

                    for (var i = 0; i <= PolynomialDegree; i++)
                    {
                        var t = swap & (f[i] ^ g[i]);
                        f[i] = unchecked((short)(f[i] ^ t));
                        g[i] = unchecked((short)(g[i] ^ t));
                        t = swap & (v[i] ^ r[i]);
                        v[i] = unchecked((short)(v[i] ^ t));
                        r[i] = unchecked((short)(r[i] ^ t));
                    }

                    var f0 = f[0];
                    var g0 = g[0];
                    for (var i = 0; i <= PolynomialDegree; i++)
                    {
                        g[i] = FqFreeze((f0 * g[i]) - (g0 * f[i]));
                        r[i] = FqFreeze((f0 * r[i]) - (g0 * v[i]));
                    }

                    for (var i = 0; i < PolynomialDegree; i++)
                    {
                        g[i] = g[i + 1];
                    }

                    g[PolynomialDegree] = 0;
                }

                var scale = FqRecip(f[0]);
                for (var i = 0; i < PolynomialDegree; i++)
                {
                    destination[i] = FqFreeze(scale * v[PolynomialDegree - 1 - i]);
                }
            }
            finally
            {
                Array.Clear(f);
                Array.Clear(g);
                Array.Clear(v);
                Array.Clear(r);
            }
        }

        private static short FqRecip(short value)
        {
            var result = value;
            for (var index = 1; index < Modulus - 2; index++)
            {
                result = FqFreeze(value * result);
            }

            return result;
        }

        private static void Encrypt(
            short[] destination,
            ReadOnlySpan<sbyte> noise,
            ReadOnlySpan<short> publicKey)
        {
            var product = new short[PolynomialDegree];
            try
            {
                RqMultiplySmall(product, publicKey, noise);
                for (var index = 0; index < destination.Length; index++)
                {
                    destination[index] = FqFreeze(unchecked((short)(
                        product[index] - F3Freeze(product[index]))));
                }
            }
            finally
            {
                Array.Clear(product);
            }
        }

        private static void Decrypt(
            sbyte[] destination,
            ReadOnlySpan<short> ciphertext,
            ReadOnlySpan<sbyte> f,
            ReadOnlySpan<sbyte> inverse)
        {
            var firstProduct = new short[PolynomialDegree];
            var secondProduct = new short[PolynomialDegree];
            var error = new sbyte[PolynomialDegree];
            var errorProduct = new sbyte[PolynomialDegree];

            try
            {
                RqMultiplySmall(firstProduct, ciphertext, f);
                RqMultiply3(secondProduct, firstProduct);
                for (var index = 0; index < error.Length; index++)
                {
                    error[index] = F3Freeze(secondProduct[index]);
                }

                R3Multiply(errorProduct, error, inverse);
                var mask = WeightMask(errorProduct);
                for (var index = 0; index < ShortWeight; index++)
                {
                    destination[index] = unchecked((sbyte)(((errorProduct[index] ^ 1) & ~mask) ^ 1));
                }

                for (var index = ShortWeight; index < destination.Length; index++)
                {
                    destination[index] = unchecked((sbyte)(errorProduct[index] & ~mask));
                }
            }
            finally
            {
                Array.Clear(firstProduct);
                Array.Clear(secondProduct);
                Array.Clear(error);
                Array.Clear(errorProduct);
            }
        }

        private static void Hide(
            Span<byte> ciphertext,
            Span<byte> encodedNoise,
            ReadOnlySpan<sbyte> noise,
            ReadOnlySpan<byte> publicKey,
            ReadOnlySpan<byte> cache)
        {
            short[] h = new short[PolynomialDegree];
            short[] c = new short[PolynomialDegree];
            try
            {
                SmallEncode(encodedNoise, noise);
                RqDecode(h, publicKey);
                Encrypt(c, noise, h);
                RoundedEncode(ciphertext[..RoundedEncodingSize], c);
                HashConfirm(ciphertext[RoundedEncodingSize..], encodedNoise, cache);
            }
            finally
            {
                Clear(h);
                Clear(c);
            }
        }

        private static int WeightMask(ReadOnlySpan<sbyte> value)
        {
            var weight = 0;
            for (var index = 0; index < value.Length; index++)
            {
                weight += value[index] & 1;
            }

            return NonZeroMask(unchecked((short)(weight - ShortWeight)));
        }

        private static sbyte F3Freeze(short value)
        {
            return unchecked((sbyte)(ModInt(value + 1, 3) - 1));
        }

        private static short FqFreeze(int value)
        {
            return unchecked((short)(ModInt(value + ModulusHalf, Modulus) - ModulusHalf));
        }

        private static ushort ModUint(uint value, ushort modulus)
        {
            return DivMod(value, modulus).remainder;
        }

        private static ushort ModInt(int value, ushort modulus)
        {
            var first = DivMod(unchecked((uint)value + 0x80000000U), modulus);
            var second = DivMod(0x80000000U, modulus);
            var remainder = unchecked((ushort)(first.remainder - second.remainder));
            var mask = unchecked(0U - (uint)(remainder >> 15));
            return unchecked((ushort)(remainder + (mask & modulus)));
        }

        private static (uint quotient, ushort remainder) DivMod(uint value, ushort modulus)
        {
            var inverse = 0x80000000U / modulus;
            var quotient = 0U;
            var part = (uint)(((ulong)value * inverse) >> 31);
            value = unchecked(value - (part * modulus));
            quotient += part;
            part = (uint)(((ulong)value * inverse) >> 31);
            value = unchecked(value - (part * modulus));
            quotient += part;
            value = unchecked(value - modulus);
            quotient += 1U;
            var mask = unchecked(0U - (value >> 31));
            value = unchecked(value + (mask & modulus));
            quotient = unchecked(quotient + mask);
            return (quotient, unchecked((ushort)value));
        }

        private static int NonZeroMask(short value)
        {
            var bits = unchecked((uint)(ushort)value);
            bits = unchecked(0U - bits);
            bits >>= 31;
            return unchecked((int)(0U - bits));
        }

        private static int NegativeMask(short value)
        {
            return -((value >> 15) & 1);
        }

        private static void SmallEncode(Span<byte> destination, ReadOnlySpan<sbyte> value)
        {
            var offset = 0;
            for (var index = 0; index < PolynomialDegree / 4; index++)
            {
                var x = value[offset] + 1;
                x += (value[offset + 1] + 1) << 2;
                x += (value[offset + 2] + 1) << 4;
                x += (value[offset + 3] + 1) << 6;
                destination[index] = unchecked((byte)x);
                offset += 4;
            }

            destination[PolynomialDegree / 4] = unchecked((byte)(value[offset] + 1));
        }

        private static void SmallDecode(
            sbyte[] destination,
            ReadOnlySpan<byte> source)
        {
            var offset = 0;
            for (var index = 0; index < PolynomialDegree / 4; index++)
            {
                var x = source[index];
                destination[offset++] = unchecked((sbyte)((x & 3) - 1));
                x >>= 2;
                destination[offset++] = unchecked((sbyte)((x & 3) - 1));
                x >>= 2;
                destination[offset++] = unchecked((sbyte)((x & 3) - 1));
                x >>= 2;
                destination[offset++] = unchecked((sbyte)((x & 3) - 1));
            }

            destination[offset] = unchecked((sbyte)((source[PolynomialDegree / 4] & 3) - 1));
        }

        private static void RqEncode(Span<byte> destination, ReadOnlySpan<short> value)
        {
            var r = new ushort[PolynomialDegree];
            var m = new ushort[PolynomialDegree];
            try
            {
                for (var index = 0; index < PolynomialDegree; index++)
                {
                    r[index] = unchecked((ushort)(value[index] + ModulusHalf));
                    m[index] = Modulus;
                }

                var offset = 0;
                Encode(r, m, destination, ref offset);
                if (offset != PublicKeySizeInBytes)
                {
                    throw new CryptographicException("Unexpected sntrup761 public-key encoding length.");
                }
            }
            finally
            {
                Array.Clear(r);
                Array.Clear(m);
            }
        }

        private static void RqDecode(short[] destination, ReadOnlySpan<byte> source)
        {
            var m = new ushort[PolynomialDegree];
            try
            {
                for (var index = 0; index < PolynomialDegree; index++)
                {
                    m[index] = Modulus;
                }

                var offset = 0;
                Decode(destination, source, m, ref offset);
                for (var index = 0; index < destination.Length; index++)
                {
                    destination[index] = unchecked((short)(destination[index] - ModulusHalf));
                }
            }
            finally
            {
                Array.Clear(m);
            }
        }

        private static void RoundedEncode(
            Span<byte> destination,
            ReadOnlySpan<short> value)
        {
            var r = new ushort[PolynomialDegree];
            var m = new ushort[PolynomialDegree];
            try
            {
                for (var index = 0; index < PolynomialDegree; index++)
                {
                    r[index] = unchecked((ushort)(((value[index] + ModulusHalf) * 10923) >> 15));
                    m[index] = unchecked((ushort)((Modulus + 2) / 3));
                }

                var offset = 0;
                Encode(r, m, destination, ref offset);
                if (offset != RoundedEncodingSize)
                {
                    throw new CryptographicException("Unexpected sntrup761 ciphertext encoding length.");
                }
            }
            finally
            {
                Array.Clear(r);
                Array.Clear(m);
            }
        }

        private static void RoundedDecode(
            short[] destination,
            ReadOnlySpan<byte> source)
        {
            var m = new ushort[PolynomialDegree];
            try
            {
                for (var index = 0; index < PolynomialDegree; index++)
                {
                    m[index] = unchecked((ushort)((Modulus + 2) / 3));
                }

                var offset = 0;
                Decode(destination, source, m, ref offset);
                for (var index = 0; index < destination.Length; index++)
                {
                    destination[index] = unchecked((short)((destination[index] * 3) - ModulusHalf));
                }
            }
            finally
            {
                Array.Clear(m);
            }
        }

        private static void Encode(
            ReadOnlySpan<ushort> values,
            ReadOnlySpan<ushort> moduli,
            Span<byte> destination,
            ref int offset)
        {
            if (values.Length == 1)
            {
                var value = (uint)values[0];
                var modulus = (uint)moduli[0];
                while (modulus > 1)
                {
                    destination[offset++] = unchecked((byte)value);
                    value >>= 8;
                    modulus = (modulus + 255) >> 8;
                }

                return;
            }

            var half = (values.Length + 1) / 2;
            var reducedValues = new ushort[half];
            var reducedModuli = new ushort[half];
            try
            {
                var index = 0;
                for (; index < values.Length - 1; index += 2)
                {
                    var firstModulus = moduli[index];
                    var value = (uint)values[index] + ((uint)values[index + 1] * firstModulus);
                    var modulus = (uint)moduli[index + 1] * firstModulus;
                    while (modulus >= 16384)
                    {
                        destination[offset++] = unchecked((byte)value);
                        value >>= 8;
                        modulus = (modulus + 255) >> 8;
                    }

                    reducedValues[index / 2] = unchecked((ushort)value);
                    reducedModuli[index / 2] = unchecked((ushort)modulus);
                }

                if (index < values.Length)
                {
                    reducedValues[index / 2] = values[index];
                    reducedModuli[index / 2] = moduli[index];
                }

                Encode(reducedValues, reducedModuli, destination, ref offset);
            }
            finally
            {
                Array.Clear(reducedValues);
                Array.Clear(reducedModuli);
            }
        }

        private static void Decode(
            short[] output,
            ReadOnlySpan<byte> source,
            ReadOnlySpan<ushort> moduli,
            ref int offset)
        {
            if (moduli.Length == 1)
            {
                if (moduli[0] == 1)
                {
                    output[0] = 0;
                }
                else if (moduli[0] <= 256)
                {
                    output[0] = unchecked((short)ModUint(source[offset], moduli[0]));
                }
                else
                {
                    var value = (uint)source[offset] + ((uint)source[offset + 1] << 8);
                    output[0] = unchecked((short)ModUint(value, moduli[0]));
                }

                return;
            }

            var half = (moduli.Length + 1) / 2;
            var reducedValues = new short[half];
            var reducedModuli = new ushort[half];
            var bottomValues = new ushort[moduli.Length / 2];
            var bottomMultipliers = new uint[moduli.Length / 2];
            try
            {
                var index = 0;
                for (; index < moduli.Length - 1; index += 2)
                {
                    var modulus = (uint)moduli[index] * moduli[index + 1];
                    if (modulus > (256U * 16383U))
                    {
                        bottomMultipliers[index / 2] = 256U * 256U;
                        bottomValues[index / 2] = unchecked((ushort)(
                            source[offset] + (256 * source[offset + 1])));
                        offset += 2;
                        var reduced = ((modulus + 255U) >> 8) + 255U;
                        reducedModuli[index / 2] = unchecked((ushort)(reduced >> 8));
                    }
                    else if (modulus >= 16384)
                    {
                        bottomMultipliers[index / 2] = 256U;
                        bottomValues[index / 2] = source[offset];
                        offset++;
                        reducedModuli[index / 2] = unchecked((ushort)((modulus + 255U) >> 8));
                    }
                    else
                    {
                        bottomMultipliers[index / 2] = 1U;
                        bottomValues[index / 2] = 0;
                        reducedModuli[index / 2] = unchecked((ushort)modulus);
                    }
                }

                if (index < moduli.Length)
                {
                    reducedModuli[index / 2] = moduli[index];
                }

                var nestedOffset = 0;
                Decode(reducedValues, source[offset..], reducedModuli, ref nestedOffset);
                for (index = 0; index < moduli.Length - 1; index += 2)
                {
                    var value = (uint)bottomValues[index / 2] +
                        (bottomMultipliers[index / 2] * (uint)reducedValues[index / 2]);
                    var divided = DivMod(value, moduli[index]);
                    output[index] = unchecked((short)divided.remainder);
                    output[index + 1] = unchecked((short)ModUint(
                        divided.quotient,
                        moduli[index + 1]));
                }

                if (index < moduli.Length)
                {
                    output[index] = reducedValues[index / 2];
                }
            }
            finally
            {
                Array.Clear(reducedValues);
                Array.Clear(reducedModuli);
                Array.Clear(bottomValues);
                Array.Clear(bottomMultipliers);
            }
        }

        private static void HashPrefix(Span<byte> destination, int prefix, ReadOnlySpan<byte> input)
        {
            var buffer = new byte[input.Length + 1];
            try
            {
                buffer[0] = unchecked((byte)prefix);
                input.CopyTo(buffer.AsSpan(1));
                SHA512.HashData(buffer).AsSpan(0, destination.Length).CopyTo(destination);
            }
            finally
            {
                Array.Clear(buffer);
            }
        }

        private static void HashConfirm(
            Span<byte> destination,
            ReadOnlySpan<byte> encodedInput,
            ReadOnlySpan<byte> cache)
        {
            Span<byte> buffer = stackalloc byte[HashSizeInBytes * 2];
            HashPrefix(buffer[..HashSizeInBytes], 3, encodedInput);
            cache.CopyTo(buffer[HashSizeInBytes..]);
            HashPrefix(destination, 2, buffer);
        }

        private static void HashSession(
            Span<byte> destination,
            int prefix,
            ReadOnlySpan<byte> encodedInput,
            ReadOnlySpan<byte> ciphertext)
        {
            Span<byte> buffer = stackalloc byte[HashSizeInBytes + CiphertextSizeInBytes];
            HashPrefix(buffer[..HashSizeInBytes], 3, encodedInput);
            ciphertext.CopyTo(buffer[HashSizeInBytes..]);
            HashPrefix(destination, prefix, buffer);
        }

        private static int CiphertextDifferenceMask(
            ReadOnlySpan<byte> first,
            ReadOnlySpan<byte> second)
        {
            var different = 0U;
            for (var index = 0; index < CiphertextSizeInBytes; index++)
            {
                different |= (uint)(first[index] ^ second[index]);
            }

            return (int)((different - 1U) >> 8 & 1U) - 1;
        }

        private static void Clear(short[] value)
        {
            Array.Clear(value);
        }

        private static void Clear(sbyte[] value)
        {
            if (value is not null)
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(value.AsSpan()));
            }
        }
    }
}
