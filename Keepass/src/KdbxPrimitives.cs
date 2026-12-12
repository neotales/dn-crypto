using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Neotales.KeePass
{

    /// <summary>
    /// A KDBX UUID: the 16-byte identifier the format uses for groups, entries,
    /// tags, icons and inner random streams.
    /// </summary>
    /// <remarks>
    /// Stored as two 64-bit halves rather than a GUID because the format's byte order
    /// is a fixed little-endian one and round-tripping through <see cref="Guid"/>
    /// would make the reader guess at it.
    /// </remarks>
    public readonly struct KdbxUuid : IEquatable<KdbxUuid>
    {
        private readonly ulong high;
        private readonly ulong low;

        private KdbxUuid(ulong high, ulong low)
        {
            this.high = high;
            this.low = low;
        }

        /// <summary>
        /// Gets the all-zero UUID, which KDBX uses to mean "none".
        /// </summary>
        public static KdbxUuid Zero
        {
            get;
        }

        /// <summary>
        /// Creates a UUID from 16 random bytes.
        /// </summary>
        /// <returns>A fresh identifier, from the platform's cryptographic generator.</returns>
        public static KdbxUuid NewRandom()
        {
            Span<byte> bytes = stackalloc byte[16];
            RandomNumberGenerator.Fill(bytes);
            return FromBytes(bytes);
        }

        /// <summary>
        /// Creates a UUID from its 16 bytes in KDBX order.
        /// </summary>
        /// <param name="bytes">Exactly 16 bytes, the first eight becoming the high half.</param>
        /// <returns>The identifier those bytes name.</returns>
        /// <exception cref="ArgumentException"><paramref name="bytes"/> is not 16 bytes long.</exception>
        public static KdbxUuid FromBytes(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length != 16)
            {
                throw new ArgumentException("A KDBX UUID must contain exactly 16 bytes.", nameof(bytes));
            }

            return new KdbxUuid(
                BinaryPrimitives.ReadUInt64BigEndian(bytes),
                BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]));
        }

        /// <summary>
        /// Reads a UUID from the Base64 form a KDBX XML document carries.
        /// </summary>
        /// <param name="value">Base64 of exactly 16 bytes.</param>
        /// <returns>The identifier those bytes name.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        /// <exception cref="FormatException">
        /// <paramref name="value"/> is not Base64, or does not decode to 16 bytes.
        /// </exception>
        public static KdbxUuid ParseBase64(string value)
        {
            ArgumentNullException.ThrowIfNull(value);
            Span<byte> bytes = stackalloc byte[16];
            if (!Convert.TryFromBase64String(value, bytes, out var written) || written != bytes.Length)
            {
                throw new FormatException("A KDBX UUID must be Base64-encoded 16-byte data.");
            }

            return FromBytes(bytes);
        }

        /// <summary>
        /// Writes the 16 bytes of this identifier.
        /// </summary>
        /// <param name="destination">At least 16 bytes; the first 16 are written.</param>
        /// <returns>
        /// <see langword="true"/> if <paramref name="destination"/> was long enough;
        /// <see langword="false"/> if it was too short and nothing was written.
        /// </returns>
        public bool TryWriteBytes(Span<byte> destination)
        {
            if (destination.Length < 16)
            {
                return false;
            }

            BinaryPrimitives.WriteUInt64BigEndian(destination, this.high);
            BinaryPrimitives.WriteUInt64BigEndian(destination[8..], this.low);
            return true;
        }

        /// <summary>
        /// Renders this identifier as the Base64 a KDBX XML document carries.
        /// </summary>
        /// <returns>A 24-character Base64 string.</returns>
        public string ToBase64String()
        {
            Span<byte> bytes = stackalloc byte[16];
            this.TryWriteBytes(bytes);
            return Convert.ToBase64String(bytes);
        }

        /// <summary>
        /// Compares two identifiers by their bytes.
        /// </summary>
        /// <param name="other">The identifier to compare with.</param>
        /// <returns><see langword="true"/> if both halves are equal.</returns>
        public bool Equals(KdbxUuid other)
        {
            return this.high == other.high && this.low == other.low;
        }

        /// <summary>
        /// Compares this identifier with an object.
        /// </summary>
        /// <param name="obj">The object to compare with.</param>
        /// <returns>
        /// <see langword="true"/> if <paramref name="obj"/> is a
        /// <see cref="KdbxUuid"/> with the same bytes.
        /// </returns>
        public override bool Equals(object? obj)
        {
            return obj is KdbxUuid other && this.Equals(other);
        }

        /// <summary>
        /// Returns a hash consistent with <see cref="Equals(KdbxUuid)"/>.
        /// </summary>
        /// <returns>The hash of the two halves.</returns>
        public override int GetHashCode()
        {
            return HashCode.Combine(this.high, this.low);
        }

        /// <summary>
        /// Renders this identifier as Base64.
        /// </summary>
        /// <returns>The same text <see cref="ToBase64String"/> returns.</returns>
        public override string ToString()
        {
            return this.ToBase64String();
        }

        /// <summary>
        /// Compares two identifiers for equality.
        /// </summary>
        /// <param name="left">The first identifier.</param>
        /// <param name="right">The second identifier.</param>
        /// <returns><see langword="true"/> if both halves are equal.</returns>
        public static bool operator ==(KdbxUuid left, KdbxUuid right)
        {
            return left.Equals(right);
        }

        /// <summary>
        /// Compares two identifiers for inequality.
        /// </summary>
        /// <param name="left">The first identifier.</param>
        /// <param name="right">The second identifier.</param>
        /// <returns><see langword="true"/> if either half differs.</returns>
        public static bool operator !=(KdbxUuid left, KdbxUuid right)
        {
            return !left.Equals(right);
        }
    }

    /// <summary>
    /// The KDBX timestamp: a count of seconds from 0001-01-01, written as a
    /// little-endian 64-bit integer.
    /// </summary>
    public static class KdbxTimestamp
    {
        /// <summary>
        /// Reads a timestamp from its eight-byte form.
        /// </summary>
        /// <param name="bytes">Exactly 8 bytes, little-endian.</param>
        /// <returns>The instant those seconds name.</returns>
        /// <exception cref="ArgumentException"><paramref name="bytes"/> is not 8 bytes long.</exception>
        /// <exception cref="FormatException">
        /// The second count is outside the range <see cref="DateTimeOffset"/> can
        /// represent, which a corrupt or hostile header can produce.
        /// </exception>
        public static DateTimeOffset FromBytes(ReadOnlySpan<byte> bytes)
        {
            if (bytes.Length != sizeof(long))
            {
                throw new ArgumentException("A KDBX timestamp must contain exactly 8 bytes.", nameof(bytes));
            }

            var seconds = BinaryPrimitives.ReadInt64LittleEndian(bytes);
            try
            {
                return DateTimeOffset.MinValue.AddSeconds(seconds);
            }
            catch (ArgumentOutOfRangeException exception)
            {
                throw new FormatException("The KDBX timestamp is outside the supported range.", exception);
            }
        }

        /// <summary>
        /// Writes a timestamp in its eight-byte form.
        /// </summary>
        /// <param name="value">
        /// The instant, which is converted to UTC first. It must be a whole number of
        /// seconds.
        /// </param>
        /// <param name="destination">At least 8 bytes; the first 8 are written.</param>
        /// <exception cref="ArgumentException">
        /// <paramref name="destination"/> is shorter than 8 bytes, or
        /// <paramref name="value"/> has a fractional second.
        /// </exception>
        public static void WriteBytes(DateTimeOffset value, Span<byte> destination)
        {
            if (destination.Length < sizeof(long))
            {
                throw new ArgumentException("The destination must contain at least 8 bytes.", nameof(destination));
            }

            var utc = value.ToUniversalTime();
            if (utc.Ticks % TimeSpan.TicksPerSecond != 0)
            {
                throw new ArgumentException("KDBX timestamps have second precision.", nameof(value));
            }

            var seconds = (utc.Ticks - DateTimeOffset.MinValue.Ticks) / TimeSpan.TicksPerSecond;
            BinaryPrimitives.WriteInt64LittleEndian(destination, seconds);
        }
    }

    /// <summary>
    /// A KDBX colour: a 24-bit RGB value, or the empty colour that means
    /// "inherit".
    /// </summary>
    /// <remarks>
    /// The format writes the colour as <c>#RRGGBB</c>, and an entry with no colour
    /// carries an empty string rather than black. That distinction is the whole
    /// reason this is a type rather than three bytes: black is a colour somebody
    /// chose and empty is a colour nobody chose.
    /// </remarks>
    public readonly struct KdbxColor : IEquatable<KdbxColor>
    {
        private KdbxColor(byte red, byte green, byte blue, bool isEmpty)
        {
            this.Red = red;
            this.Green = green;
            this.Blue = blue;
            this.IsEmpty = isEmpty;
        }

        /// <summary>
        /// Gets the empty colour, which means "inherit from the parent group".
        /// </summary>
        public static KdbxColor Empty { get; } = new(0, 0, 0, true);

        /// <summary>
        /// Gets the red channel. It is zero for <see cref="Empty"/>.
        /// </summary>
        public byte Red
        {
            get;
        }

        /// <summary>
        /// Gets the green channel. It is zero for <see cref="Empty"/>.
        /// </summary>
        public byte Green
        {
            get;
        }

        /// <summary>
        /// Gets the blue channel. It is zero for <see cref="Empty"/>.
        /// </summary>
        public byte Blue
        {
            get;
        }

        /// <summary>
        /// Gets a value indicating whether this is the empty colour rather than a
        /// colour somebody chose.
        /// </summary>
        public bool IsEmpty
        {
            get;
        }

        /// <summary>
        /// Reads a colour from the <c>#RRGGBB</c> form, or from the empty string.
        /// </summary>
        /// <param name="value">Either an empty string or seven characters beginning with <c>#</c>.</param>
        /// <returns>The colour, or <see cref="Empty"/> for an empty string.</returns>
        /// <exception cref="FormatException">
        /// <paramref name="value"/> is neither empty nor a well-formed
        /// <c>#RRGGBB</c> triple.
        /// </exception>
        public static KdbxColor Parse(string value)
        {
            if (!TryParse(value, out var color))
            {
                throw new FormatException("A KDBX color must be empty or #RRGGBB.");
            }

            return color;
        }

        /// <summary>
        /// Reads a colour from the <c>#RRGGBB</c> form, or from the empty string,
        /// without throwing.
        /// </summary>
        /// <param name="value">Either an empty string or seven characters beginning with <c>#</c>.</param>
        /// <param name="color">
        /// The colour that was read, or the empty colour when the text was not a
        /// colour.
        /// </param>
        /// <returns><see langword="true"/> if <paramref name="value"/> was a colour.</returns>
        public static bool TryParse(string? value, out KdbxColor color)
        {
            if (string.IsNullOrEmpty(value))
            {
                color = Empty;
                return true;
            }

            if (value.Length != 7 || value[0] != '#' ||
                !byte.TryParse(value.AsSpan(1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var red) ||
                !byte.TryParse(value.AsSpan(3, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var green) ||
                !byte.TryParse(value.AsSpan(5, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var blue))
            {
                color = default;
                return false;
            }

            color = new KdbxColor(red, green, blue, false);
            return true;
        }

        /// <summary>
        /// Compares two colours by all four of their fields.
        /// </summary>
        /// <param name="other">The colour to compare with.</param>
        /// <returns><see langword="true"/> if the channels and emptiness agree.</returns>
        public bool Equals(KdbxColor other)
        {
            return this.Red == other.Red && this.Green == other.Green &&
                this.Blue == other.Blue && this.IsEmpty == other.IsEmpty;
        }

        /// <summary>
        /// Compares this colour with an object.
        /// </summary>
        /// <param name="obj">The object to compare with.</param>
        /// <returns>
        /// <see langword="true"/> if <paramref name="obj"/> is a
        /// <see cref="KdbxColor"/> with the same channels and the same emptiness.
        /// </returns>
        public override bool Equals(object? obj)
        {
            return obj is KdbxColor other && this.Equals(other);
        }

        /// <summary>
        /// Returns a hash consistent with <see cref="Equals(KdbxColor)"/>.
        /// </summary>
        /// <returns>The hash of the channels and the emptiness flag.</returns>
        public override int GetHashCode()
        {
            return HashCode.Combine(this.Red, this.Green, this.Blue, this.IsEmpty);
        }

        /// <summary>
        /// Renders this colour as <c>#RRGGBB</c>, or as the empty string for
        /// <see cref="Empty"/>.
        /// </summary>
        /// <returns>The text a KDBX XML document carries.</returns>
        public override string ToString()
        {
            return this.IsEmpty
                ? string.Empty
                : string.Create(CultureInfo.InvariantCulture, $"#{this.Red:X2}{this.Green:X2}{this.Blue:X2}");
        }
    }

    /// <summary>
    /// The three-valued Boolean a KDBX XML document uses, where a third state is not
    /// the same as <see langword="false"/>.
    /// </summary>
    public static class KdbxBoolean
    {
        /// <summary>
        /// Reads the <c>True</c>, <c>False</c> or <c>null</c> text form.
        /// </summary>
        /// <param name="value">One of those three strings, matched exactly.</param>
        /// <returns>The value, with <see langword="null"/> for <c>null</c>.</returns>
        /// <exception cref="FormatException"><paramref name="value"/> is none of the three.</exception>
        public static bool? ParseNullable(string value)
        {
            return value switch
            {
                "True" => true,
                "False" => false,
                "null" => null,
                _ => throw new FormatException("A KDBX nullable Boolean must be True, False, or null."),
            };
        }

        /// <summary>
        /// Writes the three-valued text form.
        /// </summary>
        /// <param name="value">The value to write.</param>
        /// <returns><c>True</c>, <c>False</c> or <c>null</c>.</returns>
        public static string FormatNullable(bool? value)
        {
            return value switch
            {
                true => "True",
                false => "False",
                null => "null",
            };
        }
    }

    /// <summary>
    /// The tag list of an entry or group, which KDBX stores as one semicolon-joined
    /// string.
    /// </summary>
    public static class KdbxTags
    {
        /// <summary>
        /// Splits a stored tag string.
        /// </summary>
        /// <param name="value">
        /// The stored string. An empty string is an empty list rather than a list of
        /// one empty tag.
        /// </param>
        /// <returns>The tags, in stored order.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        public static IReadOnlyList<string> Parse(string value)
        {
            ArgumentNullException.ThrowIfNull(value);
            return value.Length == 0 ? [] : value.Split(';');
        }

        /// <summary>
        /// Joins tags into the stored form.
        /// </summary>
        /// <param name="tags">The tags to join.</param>
        /// <returns>The semicolon-joined string.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="tags"/> is <see langword="null"/>.</exception>
        /// <exception cref="ArgumentException">
        /// A tag is empty or contains a semicolon, either of which cannot be
        /// represented in the stored form and would change the list on a round trip.
        /// </exception>
        public static string Format(IEnumerable<string> tags)
        {
            ArgumentNullException.ThrowIfNull(tags);
            var values = tags.ToArray();
            if (values.Any(tag => string.IsNullOrEmpty(tag) || tag.Contains(';', StringComparison.Ordinal)))
            {
                throw new ArgumentException("A KDBX tag must not be empty or contain a semicolon.", nameof(tags));
            }

            return string.Join(';', values);
        }
    }
}
