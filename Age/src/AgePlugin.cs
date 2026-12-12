namespace Neotales.Age
{

    /// <summary>
    /// Provides parsing and construction helpers for age plugin clients and servers.
    /// </summary>
    public static class AgePlugin
    {
        /// <summary>
        /// Creates an age plugin server.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <returns>The new plugin server.</returns>
        public static AgePluginServer NewServer(string name)
        {
            return new AgePluginServer(name);
        }

        /// <summary>
        /// Creates a plugin recipient from its Bech32 encoding.
        /// </summary>
        /// <param name="encoding">The <c>age1name1...</c> recipient encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed plugin recipient.</returns>
        public static AgePluginRecipient NewRecipient(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return new AgePluginRecipient(encoding, ui, options);
        }

        /// <summary>
        /// Parses a plugin recipient encoding.
        /// </summary>
        /// <param name="encoding">The <c>age1name1...</c> recipient encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed plugin recipient.</returns>
        public static AgePluginRecipient ParseRecipient(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return NewRecipient(encoding, ui, options);
        }

        /// <summary>
        /// Creates a plugin identity from its Bech32 encoding.
        /// </summary>
        /// <param name="encoding">The <c>AGE-PLUGIN-NAME-1...</c> identity
        /// encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed plugin identity.</returns>
        public static AgePluginIdentity NewIdentity(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return new AgePluginIdentity(encoding, ui, options);
        }

        /// <summary>
        /// Parses a plugin identity encoding.
        /// </summary>
        /// <param name="encoding">The <c>AGE-PLUGIN-NAME-1...</c> identity
        /// encoding.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The parsed plugin identity.</returns>
        public static AgePluginIdentity ParseIdentity(
            string encoding,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return NewIdentity(encoding, ui, options);
        }

        /// <summary>
        /// Creates a plugin identity with an empty encoded payload.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <param name="ui">Optional user-interaction callbacks.</param>
        /// <param name="options">Optional process configuration.</param>
        /// <returns>The new plugin identity.</returns>
        public static AgePluginIdentity NewIdentityWithoutData(
            string name,
            AgePluginClientUI? ui = null,
            AgePluginClientOptions? options = null)
        {
            return new AgePluginIdentity(AgePluginEncoding.EncodeIdentity(name, []), ui, options);
        }

        /// <summary>
        /// Encodes plugin recipient data using the supplied plugin name.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <param name="data">The recipient payload.</param>
        /// <returns>The encoded recipient, or an empty string for an invalid
        /// name.</returns>
        public static string EncodeRecipient(string name, byte[]? data)
        {
            return AgePluginEncoding.EncodeRecipient(name, data ?? []);
        }

        /// <summary>
        /// Encodes plugin identity data using the supplied plugin name.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <param name="data">The identity payload.</param>
        /// <returns>The encoded identity, or an empty string for an invalid name.</returns>
        public static string EncodeIdentity(string name, byte[]? data)
        {
            return AgePluginEncoding.EncodeIdentity(name, data ?? []);
        }

        /// <summary>
        /// Tries to parse a plugin recipient encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="name">The parsed plugin name.</param>
        /// <param name="data">The decoded payload.</param>
        /// <returns><see langword="true"/> when the encoding is valid.</returns>
        public static bool TryParseRecipient(
            string? encoding,
            out string name,
            out byte[] data)
        {
            return AgePluginEncoding.TryParseRecipient(encoding, out name, out data);
        }

        /// <summary>
        /// Tries to parse a plugin identity encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="name">The parsed plugin name.</param>
        /// <param name="data">The decoded payload.</param>
        /// <returns><see langword="true"/> when the encoding is valid.</returns>
        public static bool TryParseIdentity(
            string? encoding,
            out string name,
            out byte[] data)
        {
            return AgePluginEncoding.TryParseIdentity(encoding, out name, out data);
        }
    }

    /// <summary>
    /// Encodes and decodes age plugin Bech32 strings.
    /// </summary>
    public static class AgePluginEncoding
    {
        private const string AllowedNameCharacters =
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-._";

        /// <summary>
        /// Encodes plugin recipient data using the supplied plugin name.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <param name="data">The recipient payload.</param>
        /// <returns>The encoded recipient, or an empty string for an invalid name.</returns>
        public static string EncodeRecipient(string name, byte[]? data)
        {
            if (!IsValidName(name))
                return string.Empty;

            return Bech32.Encode("age1" + name.ToLowerInvariant(), data ?? []);
        }

        /// <summary>
        /// Encodes plugin identity data using the supplied plugin name.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        /// <param name="data">The identity payload.</param>
        /// <returns>The encoded identity, or an empty string for an invalid name.</returns>
        public static string EncodeIdentity(string name, byte[]? data)
        {
            if (!IsValidName(name))
                return string.Empty;

            return Bech32.Encode("age-plugin-" + name + "-", data ?? []).ToUpperInvariant();
        }

        /// <summary>
        /// Parses a plugin recipient encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <returns>The lower-case plugin name and decoded payload.</returns>
        public static (string name, byte[] data) ParseRecipient(string encoding)
        {
            ParseRecipient(encoding, out var name, out var data);
            return (name, data);
        }

        /// <summary>
        /// Parses a plugin identity encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <returns>The lower-case plugin name and decoded payload.</returns>
        public static (string name, byte[] data) ParseIdentity(string encoding)
        {
            ParseIdentity(encoding, out var name, out var data);
            return (name, data);
        }

        /// <summary>
        /// Tries to parse a plugin recipient encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="name">The parsed plugin name.</param>
        /// <param name="data">The decoded payload.</param>
        /// <returns><see langword="true"/> when the encoding is valid.</returns>
        public static bool TryParseRecipient(
            string? encoding,
            out string name,
            out byte[] data)
        {
            name = string.Empty;
            data = [];
            if (encoding is null)
                return false;

            try
            {
                var (hrp, decoded) = Bech32.Decode(encoding);
                if (!hrp.StartsWith("age1", StringComparison.Ordinal))
                    return false;

                var parsedName = hrp["age1".Length..];
                if (!IsValidName(parsedName))
                    return false;

                name = parsedName.ToLowerInvariant();
                data = decoded;
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        /// <summary>
        /// Tries to parse a plugin identity encoding.
        /// </summary>
        /// <param name="encoding">The encoding to parse.</param>
        /// <param name="name">The parsed plugin name.</param>
        /// <param name="data">The decoded payload.</param>
        /// <returns><see langword="true"/> when the encoding is valid.</returns>
        public static bool TryParseIdentity(
            string? encoding,
            out string name,
            out byte[] data)
        {
            name = string.Empty;
            data = [];
            if (encoding is null)
                return false;

            try
            {
                var (hrp, decoded) = Bech32.Decode(encoding);
                const string prefix = "age-plugin-";
                if (!hrp.StartsWith(prefix, StringComparison.Ordinal) ||
                    !hrp.EndsWith('-'))
                {
                    return false;
                }

                var parsedName = hrp[prefix.Length..^1];
                if (!IsValidName(parsedName))
                    return false;

                name = parsedName.ToLowerInvariant();
                data = decoded;
                return true;
            }
            catch (FormatException)
            {
                return false;
            }
        }

        /// <summary>
        /// Determines whether a plugin name is valid for process launch.
        /// </summary>
        /// <param name="name">The plugin name.</param>
        /// <returns><see langword="true"/> when the name is valid.</returns>
        public static bool IsValidName(string? name)
        {
            if (string.IsNullOrEmpty(name))
                return false;

            if (name.Contains('/') || name.Contains('\\'))
                return false;

            foreach (var character in name)
            {
                if (AllowedNameCharacters.IndexOf(character) < 0)
                    return false;
            }

            return true;
        }

        /// <summary>
        /// Parses a recipient encoding, or refuses it.
        /// </summary>
        /// <param name="encoding">The plugin recipient encoding.</param>
        /// <param name="name">The plugin name, lower cased.</param>
        /// <param name="data">The plugin payload, or an empty array when it has none.</param>
        /// <exception cref="FormatException">The encoding is invalid.</exception>
        internal static void ParseRecipient(string encoding, out string name, out byte[] data)
        {
            ArgumentNullException.ThrowIfNull(encoding);
            if (!TryParseRecipient(encoding, out name, out data))
                throw new FormatException("The age plugin recipient encoding is invalid.");
        }

        /// <summary>
        /// Parses an identity encoding, or refuses it.
        /// </summary>
        /// <param name="encoding">The plugin identity encoding.</param>
        /// <param name="name">The plugin name, lower cased.</param>
        /// <param name="data">The plugin payload, or an empty array when it has none.</param>
        /// <exception cref="FormatException">The encoding is invalid.</exception>
        internal static void ParseIdentity(string encoding, out string name, out byte[] data)
        {
            ArgumentNullException.ThrowIfNull(encoding);
            if (!TryParseIdentity(encoding, out name, out data))
                throw new FormatException("The age plugin identity encoding is invalid.");
        }
    }
}
