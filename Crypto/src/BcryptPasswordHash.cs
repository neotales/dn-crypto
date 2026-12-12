using System.Security.Cryptography;
using System.Text;

namespace Neotales.Crypto
{

    /// <summary>
    /// Provides bcrypt password hashing compatible with the modular crypt format.
    /// </summary>
    public static class BcryptPasswordHash
    {
        /// <summary>Gets the minimum supported bcrypt cost.</summary>
        public const int MinCost = 4;

        /// <summary>Gets the maximum supported bcrypt cost.</summary>
        public const int MaxCost = 31;

        /// <summary>Gets the default bcrypt cost.</summary>
        public const int DefaultCost = 10;

        /// <summary>Gets the maximum password size in bytes.</summary>
        public const int MaxPasswordSizeInBytes = 72;

        /// <summary>Gets the highest cost accepted by <see cref="Verify(ReadOnlySpan{byte}, ReadOnlySpan{char})"/>.</summary>
        public const int MaxVerificationCost = 16;

        private const int SaltSizeInBytes = 16;
        private const int HashSizeInBytes = 23;
        private static readonly byte[] magic = "OrpheanBeholderScryDoubt"u8.ToArray();

        private static ReadOnlySpan<byte> Base64Alphabet =>
            "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"u8;

        /// <summary>
        /// Hashes a password using a cryptographically random salt.
        /// </summary>
        /// <param name="password">The UTF-8 password bytes.</param>
        /// <param name="cost">The bcrypt logarithmic work factor.</param>
        /// <returns>A bcrypt modular crypt string using the <c>$2b$</c> version.</returns>
        public static string Hash(ReadOnlySpan<byte> password, int cost = DefaultCost)
        {
            var salt = RandomNumberGenerator.GetBytes(SaltSizeInBytes);

            try
            {
                return Hash(password, salt, cost);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(salt);
            }
        }

        /// <summary>
        /// Verifies a password against a bcrypt modular crypt string.
        /// </summary>
        /// <param name="password">The UTF-8 password bytes.</param>
        /// <param name="encodedHash">The bcrypt modular crypt string.</param>
        /// <returns><see langword="true" /> when the password is valid.</returns>
        public static bool Verify(ReadOnlySpan<byte> password, ReadOnlySpan<char> encodedHash)
        {
            return Verify(password, encodedHash, MaxVerificationCost);
        }

        /// <summary>
        /// Verifies a password against a bcrypt modular crypt string with a caller policy.
        /// </summary>
        /// <param name="password">The UTF-8 password bytes.</param>
        /// <param name="encodedHash">The bcrypt modular crypt string.</param>
        /// <param name="maximumCost">The largest untrusted cost accepted for verification.</param>
        /// <returns><see langword="true" /> when the password is valid.</returns>
        public static bool Verify(ReadOnlySpan<byte> password, ReadOnlySpan<char> encodedHash, int maximumCost)
        {
            ValidateVerificationCost(maximumCost);
            if (password.Length > MaxPasswordSizeInBytes)
            {
                return false;
            }

            if (!TryParse(encodedHash, out var version, out var cost, out var salt, out var expected))
            {
                return false;
            }

            try
            {
                if (cost > maximumCost)
                {
                    return false;
                }

                var actual = HashRaw(password, salt, cost);

                try
                {
                    return CryptographicOperations.FixedTimeEquals(actual, expected);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(actual);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(salt);
                CryptographicOperations.ZeroMemory(expected);
            }
        }

        /// <summary>
        /// Gets the cost encoded in a bcrypt modular crypt string.
        /// </summary>
        /// <param name="encodedHash">The bcrypt modular crypt string.</param>
        /// <returns>The bcrypt logarithmic work factor.</returns>
        public static int GetCost(ReadOnlySpan<char> encodedHash)
        {
            if (!TryParse(encodedHash, out _, out var cost, out var salt, out var hash))
            {
                throw new FormatException("The bcrypt modular crypt string is invalid.");
            }

            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(hash);
            return cost;
        }

        /// <summary>
        /// Determines whether a bcrypt modular crypt string uses a lower cost.
        /// </summary>
        /// <param name="encodedHash">The bcrypt modular crypt string.</param>
        /// <param name="desiredCost">The desired bcrypt logarithmic work factor.</param>
        /// <returns><see langword="true" /> when a rehash is needed.</returns>
        public static bool NeedsRehash(ReadOnlySpan<char> encodedHash, int desiredCost)
        {
            ValidateCost(desiredCost);
            return GetCost(encodedHash) < desiredCost;
        }

        /// <summary>
        /// Computes a bcrypt hash with the standard <c>$2a$</c> prefix.
        /// </summary>
        /// <param name="password">The password bytes, which are not modified.</param>
        /// <param name="salt">The 16 byte salt.</param>
        /// <param name="cost">The work factor, from 4 to 31.</param>
        /// <returns>
        /// The 60 character modular crypt string, in the form
        /// <c>$2a$&lt;cost&gt;$&lt;22 characters of salt&gt;&lt;31 characters of hash&gt;</c>.
        /// </returns>
        internal static string Hash(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int cost)
        {
            ValidatePassword(password);
            ValidateCost(cost);
            if (salt.Length != SaltSizeInBytes)
            {
                throw new ArgumentException("bcrypt salts must contain 16 bytes.", nameof(salt));
            }

            var saltCopy = salt.ToArray();
            var hash = HashRaw(password, saltCopy, cost);

            try
            {
                return "$2b$" + cost.ToString("D2", System.Globalization.CultureInfo.InvariantCulture) +
                    "$" + EncodeBase64(salt, SaltSizeInBytes) + EncodeBase64(hash, HashSizeInBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(saltCopy);
                CryptographicOperations.ZeroMemory(hash);
            }
        }

        private static byte[] HashRaw(ReadOnlySpan<byte> password, byte[] salt, int cost)
        {
            ValidatePassword(password);
            var key = new byte[password.Length + 1];
            password.CopyTo(key);
            var output = magic.ToArray();

            try
            {
                using var state = new OpenSshBcryptPbkdf.BlowfishState();
                state.ExpandKeyWithSalt(key, salt);
                var rounds = 1L << cost;
                for (var round = 0; round < rounds; round++)
                {
                    state.ExpandKey(key);
                    state.ExpandKey(salt);
                }

                for (var round = 0; round < 64; round++)
                {
                    for (var offset = 0; offset < output.Length; offset += 8)
                    {
                        state.Encrypt(output, offset);
                    }
                }

                return output[..HashSizeInBytes];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(output);
            }
        }

        private static bool TryParse(
            ReadOnlySpan<char> encodedHash,
            out char version,
            out int cost,
            out byte[] salt,
            out byte[] hash)
        {
            version = default;
            cost = default;
            salt = [];
            hash = [];
            if (encodedHash.Length != 60 || encodedHash[0] != '$' || encodedHash[1] != '2' ||
                encodedHash[3] != '$' || encodedHash[6] != '$' ||
                encodedHash[2] is not ('a' or 'b' or 'y') ||
                !char.IsAsciiDigit(encodedHash[4]) || !char.IsAsciiDigit(encodedHash[5]))
            {
                return false;
            }

            cost = ((encodedHash[4] - '0') * 10) + encodedHash[5] - '0';
            if (cost is < MinCost or > MaxCost)
            {
                return false;
            }

            try
            {
                salt = DecodeBase64(encodedHash.Slice(7, 22), SaltSizeInBytes);
                hash = DecodeBase64(encodedHash.Slice(29, 31), HashSizeInBytes);
                version = encodedHash[2];
                return true;
            }
            catch (FormatException)
            {
                CryptographicOperations.ZeroMemory(salt);
                CryptographicOperations.ZeroMemory(hash);
                salt = [];
                hash = [];
                return false;
            }
        }

        private static string EncodeBase64(ReadOnlySpan<byte> data, int length)
        {
            var builder = new StringBuilder();
            var offset = 0;
            while (offset < length)
            {
                var first = data[offset++];
                builder.Append((char)Base64Alphabet[first >> 2]);
                first = (byte)((first & 3) << 4);
                if (offset >= length)
                {
                    builder.Append((char)Base64Alphabet[first]);
                    break;
                }

                var second = data[offset++];
                first |= (byte)(second >> 4);
                builder.Append((char)Base64Alphabet[first]);
                first = (byte)((second & 15) << 2);
                if (offset >= length)
                {
                    builder.Append((char)Base64Alphabet[first]);
                    break;
                }

                var third = data[offset++];
                first |= (byte)(third >> 6);
                builder.Append((char)Base64Alphabet[first]);
                builder.Append((char)Base64Alphabet[third & 63]);
            }

            return builder.ToString();
        }

        private static byte[] DecodeBase64(ReadOnlySpan<char> encoded, int outputLength)
        {
            var output = new byte[outputLength];
            var offset = 0;
            var outputOffset = 0;
            while (offset < encoded.Length && outputOffset < output.Length)
            {
                var first = DecodeBase64Char(encoded[offset++]);
                var second = DecodeBase64Char(encoded[offset++]);
                output[outputOffset++] = (byte)((first << 2) | ((second & 0x30) >> 4));
                if (outputOffset >= output.Length || offset >= encoded.Length)
                {
                    break;
                }

                var third = DecodeBase64Char(encoded[offset++]);
                output[outputOffset++] = (byte)(((second & 15) << 4) | ((third & 0x3c) >> 2));
                if (outputOffset >= output.Length || offset >= encoded.Length)
                {
                    break;
                }

                var fourth = DecodeBase64Char(encoded[offset++]);
                output[outputOffset++] = (byte)(((third & 3) << 6) | fourth);
            }

            if (offset != encoded.Length || outputOffset != output.Length)
            {
                CryptographicOperations.ZeroMemory(output);
                throw new FormatException("The bcrypt base64 value is invalid.");
            }

            return output;
        }

        private static byte DecodeBase64Char(char value)
        {
            if (!char.IsAscii(value))
            {
                throw new FormatException("The bcrypt base64 value is invalid.");
            }

            var index = Base64Alphabet.IndexOf((byte)value);
            if (index < 0)
            {
                throw new FormatException("The bcrypt base64 value is invalid.");
            }

            return (byte)index;
        }

        private static void ValidateCost(int cost)
        {
            if (cost is < MinCost or > MaxCost)
            {
                throw new ArgumentOutOfRangeException(nameof(cost));
            }
        }

        private static void ValidateVerificationCost(int maximumCost)
        {
            if (maximumCost is < MinCost or > MaxVerificationCost)
            {
                throw new ArgumentOutOfRangeException(nameof(maximumCost));
            }
        }

        private static void ValidatePassword(ReadOnlySpan<byte> password)
        {
            if (password.Length > MaxPasswordSizeInBytes)
            {
                throw new ArgumentOutOfRangeException(nameof(password));
            }
        }
    }
}
