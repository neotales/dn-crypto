using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides RSAES-OAEP encryption and decryption with an explicit label.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This implementation performs the RSA operation over <see cref="RSAParameters" />
    /// because the platform RSA API does not expose an OAEP label. It is intended
    /// for interoperability with protocols that require a non-empty OAEP label.
    /// </para>
    /// <para>
    /// The caller owns the returned buffers and should clear plaintext and
    /// intermediate key material when it is no longer needed.
    /// </para>
    /// <example>
    /// <code lang="csharp">
    /// var ciphertext = RsaOaep.Encrypt(
    ///     plaintext,
    ///     rsa.ExportParameters(false),
    ///     "protocol label"u8);
    /// var roundTrip = RsaOaep.Decrypt(
    ///     ciphertext,
    ///     rsa.ExportParameters(true),
    ///     "protocol label"u8);
    /// </code>
    /// </example>
    /// </remarks>
    public static class RsaOaep
    {
        private const int HashCounterLength = 4;

        /// <summary>
        /// Encrypts a message using RSAES-OAEP with SHA-256 and an explicit label.
        /// </summary>
        /// <param name="plaintext">The message to encrypt.</param>
        /// <param name="key">The RSA public-key parameters.</param>
        /// <param name="label">The OAEP label.</param>
        /// <returns>The fixed-width RSA ciphertext.</returns>
        public static byte[] Encrypt(
            ReadOnlySpan<byte> plaintext,
            RSAParameters key,
            ReadOnlySpan<byte> label)
        {
            return Encrypt(plaintext, key, HashAlgorithmName.SHA256, label);
        }

        /// <summary>
        /// Encrypts a message using RSAES-OAEP and an explicit label.
        /// </summary>
        /// <param name="plaintext">The message to encrypt.</param>
        /// <param name="key">The RSA public-key parameters.</param>
        /// <param name="hashAlgorithm">The OAEP hash algorithm.</param>
        /// <param name="label">The OAEP label.</param>
        /// <returns>The fixed-width RSA ciphertext.</returns>
        public static byte[] Encrypt(
            ReadOnlySpan<byte> plaintext,
            RSAParameters key,
            HashAlgorithmName hashAlgorithm,
            ReadOnlySpan<byte> label)
        {
            var hashLength = GetHashLength(hashAlgorithm);
            var (modulus, exponent, modulusLength) = ReadPublicKey(key);
            var maxMessageLength = GetMaxMessageLength(modulusLength, hashLength, label.Length);
            if (plaintext.Length > maxMessageLength)
            {
                throw new CryptographicException("The RSA-OAEP message is too long.");
            }

            var messageLength = checked(modulusLength - (2 * hashLength) - 2);
            var encoded = new byte[modulusLength];
            var dataBlock = new byte[checked(modulusLength - hashLength - 1)];
            var seed = RandomNumberGenerator.GetBytes(hashLength);
            var labelHash = HashData(hashAlgorithm, label);
            var dataBlockLength = dataBlock.Length;
            var paddingLength = dataBlockLength - hashLength - plaintext.Length - 1;
            var separator = hashLength + paddingLength;
            labelHash.CopyTo(dataBlock);
            dataBlock[separator] = 1;
            plaintext.CopyTo(dataBlock.AsSpan(separator + 1));

            try
            {
                var dataBlockMask = Mgf1(seed, dataBlockLength, hashAlgorithm);
                try
                {
                    Xor(dataBlock, dataBlockMask);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dataBlockMask);
                }

                encoded[0] = 0;
                var seedOffset = 1;
                seed.CopyTo(encoded.AsSpan(seedOffset, seed.Length));
                var dataBlockOffset = seedOffset + hashLength;
                dataBlock.CopyTo(encoded.AsSpan(dataBlockOffset, dataBlockLength));

                var seedMask = Mgf1(encoded.AsSpan(dataBlockOffset, dataBlockLength), hashLength, hashAlgorithm);
                try
                {
                    Xor(encoded.AsSpan(seedOffset, hashLength), seedMask);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(seedMask);
                }

                if (messageLength < 0)
                    throw new CryptographicException("The RSA modulus is too small for RSA-OAEP.");

                return Exponentiate(encoded, modulus, exponent, modulusLength);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(encoded);
                CryptographicOperations.ZeroMemory(dataBlock);
                CryptographicOperations.ZeroMemory(seed);
                CryptographicOperations.ZeroMemory(labelHash);
            }
        }

        /// <summary>
        /// Decrypts a message using RSAES-OAEP with SHA-256 and an explicit label.
        /// </summary>
        /// <param name="ciphertext">The fixed-width RSA ciphertext.</param>
        /// <param name="key">The RSA private-key parameters.</param>
        /// <param name="label">The OAEP label.</param>
        /// <returns>The recovered message.</returns>
        /// <exception cref="CryptographicException">The ciphertext is invalid.</exception>
        public static byte[] Decrypt(
            ReadOnlySpan<byte> ciphertext,
            RSAParameters key,
            ReadOnlySpan<byte> label)
        {
            return Decrypt(ciphertext, key, HashAlgorithmName.SHA256, label);
        }

        /// <summary>
        /// Decrypts a message using RSAES-OAEP and an explicit label.
        /// </summary>
        /// <param name="ciphertext">The fixed-width RSA ciphertext.</param>
        /// <param name="key">The RSA private-key parameters.</param>
        /// <param name="hashAlgorithm">The OAEP hash algorithm.</param>
        /// <param name="label">The OAEP label.</param>
        /// <returns>The recovered message.</returns>
        /// <exception cref="CryptographicException">The ciphertext is invalid.</exception>
        public static byte[] Decrypt(
            ReadOnlySpan<byte> ciphertext,
            RSAParameters key,
            HashAlgorithmName hashAlgorithm,
            ReadOnlySpan<byte> label)
        {
            if (!TryDecrypt(ciphertext, key, hashAlgorithm, label, out var plaintext))
            {
                throw new CryptographicException("RSA-OAEP decryption failed.");
            }

            return plaintext!;
        }

        /// <summary>
        /// Attempts to decrypt a message using RSAES-OAEP with SHA-256.
        /// </summary>
        /// <param name="ciphertext">The fixed-width RSA ciphertext.</param>
        /// <param name="key">The RSA private-key parameters.</param>
        /// <param name="label">The OAEP label.</param>
        /// <param name="plaintext">The recovered message when validation succeeds.</param>
        /// <returns><see langword="true" /> when the ciphertext is valid.</returns>
        public static bool TryDecrypt(
            ReadOnlySpan<byte> ciphertext,
            RSAParameters key,
            ReadOnlySpan<byte> label,
            out byte[]? plaintext)
        {
            return TryDecrypt(ciphertext, key, HashAlgorithmName.SHA256, label, out plaintext);
        }

        /// <summary>
        /// Attempts to decrypt a message using RSAES-OAEP and an explicit label.
        /// </summary>
        /// <param name="ciphertext">The fixed-width RSA ciphertext.</param>
        /// <param name="key">The RSA private-key parameters.</param>
        /// <param name="hashAlgorithm">The OAEP hash algorithm.</param>
        /// <param name="label">The OAEP label.</param>
        /// <param name="plaintext">The recovered message when validation succeeds.</param>
        /// <returns><see langword="true" /> when the ciphertext is valid.</returns>
        public static bool TryDecrypt(
            ReadOnlySpan<byte> ciphertext,
            RSAParameters key,
            HashAlgorithmName hashAlgorithm,
            ReadOnlySpan<byte> label,
            out byte[]? plaintext)
        {
            plaintext = null;
            var hashLength = GetHashLength(hashAlgorithm);
            var (modulus, publicExponent, privateExponentBytes, modulusLength) = ReadPrivateKey(key);
            try
            {
                if (ciphertext.Length != modulusLength)
                    return false;

                _ = GetMaxMessageLength(modulusLength, hashLength, label.Length);
                var encoded = PrivateExponentiate(
                    ciphertext,
                    modulus,
                    publicExponent,
                    privateExponentBytes,
                    modulusLength);
                var dataBlockLength = checked(modulusLength - hashLength - 1);
                var dataBlock = new byte[dataBlockLength];
                var seed = new byte[hashLength];
                var labelHash = HashData(hashAlgorithm, label);
                var dataBlockMask = new byte[dataBlockLength];
                var seedMask = new byte[hashLength];
                uint valid = 0;

                try
                {
                    valid |= encoded[0];
                    var seedMaskInput = encoded.AsSpan(1 + hashLength, dataBlockLength);
                    encoded.AsSpan(1 + hashLength, dataBlockLength).CopyTo(dataBlock);
                    Mgf1(seedMaskInput, hashLength, hashAlgorithm, seedMask);
                    for (var index = 0; index < hashLength; index++)
                    {
                        seed[index] = (byte)(encoded[1 + index] ^ seedMask[index]);
                    }

                    // The first MGF1 mask is applied to the data block, and the second
                    // mask is applied to the encoded seed. Recompute the data-block
                    // mask after recovering the seed.
                    Mgf1(seed, dataBlockLength, hashAlgorithm, dataBlockMask);
                    for (var index = 0; index < dataBlockLength; index++)
                    {
                        dataBlock[index] ^= dataBlockMask[index];
                    }

                    for (var index = 0; index < hashLength; index++)
                    {
                        valid |= (uint)(dataBlock[index] ^ labelHash[index]);
                    }

                    var foundSeparator = 0u;
                    var separatorIndex = 0u;
                    for (var index = hashLength; index < dataBlockLength; index++)
                    {
                        var difference = (uint)(dataBlock[index] ^ 1);
                        var isSeparator = 1u ^ ((difference | (0u - difference)) >> 31);
                        var paddingMask = (foundSeparator ^ 1u) & (isSeparator ^ 1u);
                        valid |= (uint)dataBlock[index] & (0u - paddingMask);
                        var takeSeparator = isSeparator & (foundSeparator ^ 1u);
                        separatorIndex |= (uint)index * takeSeparator;
                        foundSeparator |= isSeparator;
                    }

                    valid |= foundSeparator ^ 1u;
                    var separator = separatorIndex;
                    if (valid != 0 || separator >= (uint)dataBlockLength)
                    {
                        return false;
                    }

                    var message = dataBlock.AsSpan((int)separator + 1).ToArray();
                    plaintext = message;
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(encoded);
                    CryptographicOperations.ZeroMemory(dataBlock);
                    CryptographicOperations.ZeroMemory(seed);
                    CryptographicOperations.ZeroMemory(labelHash);
                    CryptographicOperations.ZeroMemory(dataBlockMask);
                    CryptographicOperations.ZeroMemory(seedMask);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateExponentBytes);
            }
        }

        private static int GetHashLength(HashAlgorithmName hashAlgorithm)
        {
            if (hashAlgorithm == HashAlgorithmName.SHA256)
                return 32;

            if (hashAlgorithm == HashAlgorithmName.SHA1)
                return 20;

            if (hashAlgorithm == HashAlgorithmName.SHA384)
                return 48;

            if (hashAlgorithm == HashAlgorithmName.SHA512)
                return 64;

            throw new ArgumentException("The RSA-OAEP hash algorithm is not supported.", nameof(hashAlgorithm));
        }

        private static int GetMaxMessageLength(int modulusLength, int hashLength, int labelLength)
        {
            if (modulusLength < checked((2 * hashLength) + 2))
                throw new CryptographicException("The RSA modulus is too small for RSA-OAEP.");

            var maxMessageLength = modulusLength - (2 * hashLength) - 2;
            if (labelLength > maxMessageLength)
                throw new CryptographicException("The RSA-OAEP label is too long.");

            return maxMessageLength;
        }

        private static (BigInteger modulus, BigInteger exponent, int length) ReadPublicKey(
            RSAParameters key)
        {
            var modulusBytes = NormalizeUnsigned(key.Modulus, "RSA modulus");
            var exponentBytes = NormalizeUnsigned(key.Exponent, "RSA exponent");
            var modulus = new BigInteger(modulusBytes, isUnsigned: true, isBigEndian: true);
            var exponent = new BigInteger(exponentBytes, isUnsigned: true, isBigEndian: true);
            ValidateExponent(exponent);
            return (modulus, exponent, modulusBytes.Length);
        }

        private static (BigInteger modulus, BigInteger publicExponent, byte[] privateExponentBytes, int length) ReadPrivateKey(
            RSAParameters key)
        {
            var publicKey = ReadPublicKey(key);
            var privateExponentBytes = NormalizeUnsigned(key.D, "RSA private exponent");
            var transferred = false;
            try
            {
                var privateExponent = new BigInteger(privateExponentBytes, isUnsigned: true, isBigEndian: true);
                if (privateExponent <= BigInteger.Zero || privateExponent >= publicKey.modulus)
                    throw new CryptographicException("The RSA private exponent is invalid.");

                transferred = true;
                return (publicKey.modulus, publicKey.exponent, privateExponentBytes, publicKey.length);
            }
            finally
            {
                if (!transferred)
                    CryptographicOperations.ZeroMemory(privateExponentBytes);
            }
        }

        private static byte[] NormalizeUnsigned(byte[]? value, string name)
        {
            if (value is null || value.Length == 0)
                throw new CryptographicException(name + " is missing.");

            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
                start++;

            return value[start..];
        }

        private static void ValidateExponent(BigInteger exponent)
        {
            if (exponent < new BigInteger(3) || exponent.IsEven || GetBitLength(exponent) > 24)
                throw new CryptographicException("The RSA public exponent is invalid.");
        }

        private static int GetBitLength(BigInteger value)
        {
            if (value.IsZero)
                return 0;

            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            var leading = 0;
            while (leading < bytes.Length && bytes[leading] == 0)
                leading++;

            if (leading == bytes.Length)
                return 0;

            return ((bytes.Length - leading - 1) * 8) + BitLengthOfByte(bytes[leading]);
        }

        private static int BitLengthOfByte(byte value)
        {
            var length = 0;
            while (value != 0)
            {
                length++;
                value >>= 1;
            }

            return length;
        }

        private static byte[] Exponentiate(
            ReadOnlySpan<byte> input,
            BigInteger modulus,
            BigInteger exponent,
            int modulusLength)
        {
            var value = new BigInteger(input, isUnsigned: true, isBigEndian: true);
            if (value >= modulus)
                throw new CryptographicException("The RSA input representative is out of range.");

            var result = BigInteger.ModPow(value, exponent, modulus);
            return ToFixedWidth(result, modulusLength);
        }

        /// <summary>
        /// Raises the input to the private exponent with base blinding so the
        /// unblinded representative is never the base of the private exponentiation.
        /// </summary>
        private static byte[] PrivateExponentiate(
            ReadOnlySpan<byte> input,
            BigInteger modulus,
            BigInteger publicExponent,
            ReadOnlySpan<byte> privateExponentBytes,
            int modulusLength)
        {
            var value = new BigInteger(input, isUnsigned: true, isBigEndian: true);
            if (value >= modulus)
                throw new CryptographicException("The RSA input representative is out of range.");

            // Base blinding: with r uniform in [1, n), gcd(r, n) = 1, and e*d = 1
            // modulo the group order, (c * r^e)^d * r^-1 = c^d (mod n). The base of
            // the private ModPow is random, so a timing signal no longer tracks the
            // secret exponent's correlation with a chosen ciphertext.
            var (blindingFactor, blindingInverse) = CreateBlindingPair(modulus);
            var blindedValue = (value * BigInteger.ModPow(blindingFactor, publicExponent, modulus)) % modulus;
            var privateExponent = new BigInteger(privateExponentBytes, isUnsigned: true, isBigEndian: true);
            var blindedResult = BigInteger.ModPow(blindedValue, privateExponent, modulus);
            var result = (blindedResult * blindingInverse) % modulus;
            return ToFixedWidth(result, modulusLength);
        }

        private static (BigInteger factor, BigInteger inverse) CreateBlindingPair(BigInteger modulus)
        {
            var upper = modulus - BigInteger.One;
            var buffer = new byte[modulus.GetByteCount(isUnsigned: true)];
            try
            {
                while (true)
                {
                    RandomNumberGenerator.Fill(buffer);
                    var factor = (new BigInteger(buffer, isUnsigned: true, isBigEndian: true) % upper) + BigInteger.One;
                    if (TryModularInverse(factor, modulus, out var inverse))
                        return (factor, inverse);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }

        private static bool TryModularInverse(BigInteger value, BigInteger modulus, out BigInteger inverse)
        {
            var previousRemainder = value;
            var remainder = modulus;
            var previousCoefficient = BigInteger.One;
            var coefficient = BigInteger.Zero;

            while (!remainder.IsZero)
            {
                var quotient = previousRemainder / remainder;
                (previousRemainder, remainder) = (remainder, previousRemainder - (quotient * remainder));
                (previousCoefficient, coefficient) = (coefficient, previousCoefficient - (quotient * coefficient));
            }

            if (!previousRemainder.IsOne)
            {
                inverse = BigInteger.Zero;
                return false;
            }

            inverse = previousCoefficient % modulus;
            if (inverse.Sign < 0)
                inverse += modulus;

            return true;
        }

        private static byte[] ToFixedWidth(BigInteger value, int length)
        {
            var output = new byte[length];
            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
            try
            {
                var copyLength = Math.Min(bytes.Length, length);
                bytes.AsSpan(bytes.Length - copyLength).CopyTo(output.AsSpan(length - copyLength));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }

            return output;
        }

        private static byte[] HashData(HashAlgorithmName hashAlgorithm, ReadOnlySpan<byte> data)
        {
            using var hash = IncrementalHash.CreateHash(hashAlgorithm);
            hash.AppendData(data);
            return hash.GetHashAndReset();
        }

        private static byte[] Mgf1(
            ReadOnlySpan<byte> seed,
            int length,
            HashAlgorithmName hashAlgorithm)
        {
            var output = new byte[length];
            Mgf1(seed, length, hashAlgorithm, output);
            return output;
        }

        private static void Mgf1(
            ReadOnlySpan<byte> seed,
            int length,
            HashAlgorithmName hashAlgorithm,
            Span<byte> output)
        {
            if (length < 0 || output.Length < length)
                throw new ArgumentException("The MGF1 output length is invalid.", nameof(length));

            using var hash = IncrementalHash.CreateHash(hashAlgorithm);
            Span<byte> counter = stackalloc byte[HashCounterLength];
            var offset = 0;
            var counterValue = 0u;
            while (offset < length)
            {
                counter.Clear();
                BinaryPrimitives.WriteUInt32BigEndian(counter, counterValue++);
                hash.AppendData(seed);
                hash.AppendData(counter);
                var block = hash.GetHashAndReset();
                var count = Math.Min(block.Length, length - offset);
                try
                {
                    block.AsSpan(0, count).CopyTo(output.Slice(offset, count));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(block);
                }

                offset += count;
            }
        }

        private static void Xor(Span<byte> left, ReadOnlySpan<byte> right)
        {
            if (left.Length != right.Length)
                throw new ArgumentException("The XOR buffers must have the same length.", nameof(right));

            for (var index = 0; index < left.Length; index++)
                left[index] ^= right[index];
        }
    }
}
