using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Splits and combines secrets using Shamir secret sharing over GF(256).
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// var shares = ShamirSecretSharing.Split("secret"u8.ToArray(), 3, 5);
    /// var recovered = ShamirSecretSharing.Combine(shares.Take(3));
    /// Assert.Equal("secret"u8.ToArray(), recovered);
    /// </code>
    /// </example>
    /// </remarks>
    public static class ShamirSecretSharing
    {
        /// <summary>
        /// Splits a secret into shares.
        /// </summary>
        /// <param name="secret">The secret bytes.</param>
        /// <param name="threshold">The number of shares required for recovery.</param>
        /// <param name="shareCount">The number of shares to create.</param>
        /// <returns>The generated shares.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var shares = ShamirSecretSharing.Split("secret"u8.ToArray(), 2, 3);
        /// Assert.Equal(3, shares.Length);
        /// </code>
        /// </example>
        /// </remarks>
        public static ShamirShare[] Split(ReadOnlySpan<byte> secret, int threshold, int shareCount)
        {
            ValidateSplit(secret, threshold, shareCount);
            var coefficients = new byte[threshold];
            var shares = new ShamirShare[shareCount];
            for (var index = 0; index < shares.Length; index++)
            {
                shares[index] = new ShamirShare((byte)(index + 1), new byte[secret.Length]);
            }

            for (var byteIndex = 0; byteIndex < secret.Length; byteIndex++)
            {
                coefficients[0] = secret[byteIndex];
                RandomNumberGenerator.Fill(coefficients.AsSpan(1));
                foreach (var share in shares)
                {
                    share.Value[byteIndex] = Evaluate(coefficients, share.Index);
                }
            }

            CryptographicOperations.ZeroMemory(coefficients);
            return shares;
        }

        /// <summary>
        /// Combines shares to recover the original secret.
        /// </summary>
        /// <param name="shares">The shares to combine.</param>
        /// <returns>The recovered secret bytes.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var shares = ShamirSecretSharing.Split("secret"u8.ToArray(), 2, 3);
        /// var recovered = ShamirSecretSharing.Combine(shares.Take(2));
        /// Assert.Equal("secret"u8.ToArray(), recovered);
        /// </code>
        /// </example>
        /// </remarks>
        public static byte[] Combine(IEnumerable<ShamirShare> shares)
        {
            ArgumentNullException.ThrowIfNull(shares);
            var shareArray = shares.ToArray();
            ValidateCombine(shareArray);
            var secret = new byte[shareArray[0].Value.Length];
            var basis = new int[shareArray.Length];

            // The interpolation coefficients depend only on the public share
            // indices, so they are computed once per share set instead of once
            // per secret byte.
            for (var i = 0; i < shareArray.Length; i++)
            {
                var xi = shareArray[i].Index;
                var coefficient = 1;
                for (var j = 0; j < shareArray.Length; j++)
                {
                    if (i == j)
                    {
                        continue;
                    }

                    var xj = shareArray[j].Index;
                    coefficient = Multiply(coefficient, Divide(xj, xi ^ xj));
                }

                basis[i] = coefficient;
            }

            for (var byteIndex = 0; byteIndex < secret.Length; byteIndex++)
            {
                var value = 0;
                for (var i = 0; i < shareArray.Length; i++)
                {
                    value ^= Multiply(shareArray[i].Value[byteIndex], basis[i]);
                }

                secret[byteIndex] = (byte)value;
            }

            return secret;
        }

        private static void ValidateSplit(ReadOnlySpan<byte> secret, int threshold, int shareCount)
        {
            if (secret.IsEmpty)
            {
                throw new ArgumentException("Secret must not be empty.", nameof(secret));
            }

            if (threshold < 2)
            {
                throw new ArgumentOutOfRangeException(nameof(threshold), "Threshold must be at least two.");
            }

            if (shareCount < threshold)
            {
                throw new ArgumentOutOfRangeException(nameof(shareCount), "Share count must be at least the threshold.");
            }

            if (shareCount > byte.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(shareCount), "Share count must not exceed 255.");
            }
        }

        private static void ValidateCombine(ShamirShare[] shares)
        {
            if (shares.Length < 2)
            {
                throw new ArgumentException("At least two shares are required.", nameof(shares));
            }

            var length = shares[0].Value.Length;
            var seen = new bool[256];
            foreach (var share in shares)
            {
                if (share.Index == 0)
                {
                    throw new ArgumentException("Share index must be non-zero.", nameof(shares));
                }

                if (seen[share.Index])
                {
                    throw new ArgumentException("Duplicate share index.", nameof(shares));
                }

                seen[share.Index] = true;

                if (share.Value.Length != length)
                {
                    throw new ArgumentException("All shares must have the same length.", nameof(shares));
                }
            }
        }

        private static byte Evaluate(ReadOnlySpan<byte> coefficients, byte x)
        {
            var result = 0;
            for (var i = coefficients.Length - 1; i >= 0; i--)
            {
                result = Multiply(result, x) ^ coefficients[i];
            }

            return (byte)result;
        }

        private static int Divide(int left, int right)
        {
            if (right == 0)
            {
                throw new DivideByZeroException();
            }

            return left == 0 ? 0 : Multiply(left, Invert(right));
        }

        private static int Invert(int value)
        {
            // In GF(256) every nonzero element satisfies value^254 = value^-1.
            // Bits 1 through 7 of 254 are set, so seven squarings and multiplies
            // give a fixed trip count independent of the value.
            var result = 1;
            var factor = Multiply(value, value);
            for (var i = 0; i < 7; i++)
            {
                result = Multiply(result, factor);
                factor = Multiply(factor, factor);
            }

            return result;
        }

        private static int Multiply(int left, int right)
        {
            // Russian-peasant multiplication with a fixed eight rounds. The
            // conditional XORs are mask arithmetic, so the loop count and the
            // control flow do not depend on either operand.
            var a = left & 0xFF;
            var b = right & 0xFF;
            var product = 0;
            for (var i = 0; i < 8; i++)
            {
                var bit = b & 1;
                product ^= a & (0 - bit);
                var carry = (a >> 7) & 1;
                a = (a << 1) & 0xFF;
                a ^= 0x1B & (0 - carry);
                b >>= 1;
            }

            return product & 0xFF;
        }
    }
}
