using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Represents an Ed25519 point in extended Edwards coordinates.
    /// </summary>
    /// <remarks>
    /// This internal type only supports strict compressed-point decoding and encoding.
    /// Group arithmetic is added separately after full vector validation is available.
    /// </remarks>
    internal readonly struct Ed25519Point
    {
        private static readonly FieldElement25519 curveD = new(929955233495203, 466365720129213, 1662059464998953, 2033849074728123, 1442794654840575);

        private Ed25519Point(FieldElement25519 x, FieldElement25519 y, FieldElement25519 z, FieldElement25519 t)
        {
            this.X = x;
            this.Y = y;
            this.Z = z;
            this.T = t;
        }

        /// <summary>
        /// Gets the Edwards identity point.
        /// </summary>
        public static Ed25519Point Identity
        {
            get
            {
                return new Ed25519Point(
                    FieldElement25519.Zero,
                    FieldElement25519.One,
                    FieldElement25519.One,
                    FieldElement25519.Zero);
            }
        }

        private FieldElement25519 X
        {
            get;
        }

        private FieldElement25519 Y
        {
            get;
        }

        private FieldElement25519 Z
        {
            get;
        }

        private FieldElement25519 T
        {
            get;
        }

        /// <summary>
        /// Strictly decodes an RFC 8032 compressed Ed25519 point.
        /// </summary>
        /// <param name="encoded">The 32 byte encoded point.</param>
        /// <param name="point">Receives the decoded point on success, and the default on failure.</param>
        /// <returns><see langword="true"/> when the bytes are a canonical encoding of a point on the curve; <see langword="false"/> otherwise.</returns>
        public static bool TryDecode(ReadOnlySpan<byte> encoded, out Ed25519Point point)
        {
            point = default;
            if (encoded.Length != 32)
            {
                return false;
            }

            Span<byte> encodedY = stackalloc byte[32];
            encoded.CopyTo(encodedY);
            var sign = (encodedY[31] & 0x80) != 0;
            encodedY[31] &= 0x7f;

            if (!FieldElement25519.TryDecodeCanonical(encodedY, out var y))
            {
                return false;
            }

            var ySquared = FieldElement25519.Square(y);
            var numerator = FieldElement25519.Subtract(ySquared, FieldElement25519.One);
            var denominator = FieldElement25519.Add(FieldElement25519.Multiply(curveD, ySquared), FieldElement25519.One);
            var xSquared = FieldElement25519.Multiply(numerator, FieldElement25519.Invert(denominator));

            if (!FieldElement25519.TrySqrt(xSquared, out var x))
            {
                return false;
            }

            if (FieldElement25519.AreEqual(x, FieldElement25519.Zero) && sign)
            {
                return false;
            }

            if (FieldElement25519.IsNegative(x) != sign)
            {
                x = FieldElement25519.Negate(x);
            }

            point = new Ed25519Point(x, y, FieldElement25519.One, FieldElement25519.Multiply(x, y));
            return true;
        }

        /// <summary>
        /// Adds two points with the complete extended-coordinate formula.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>The sum of the two points.</returns>
        public static Ed25519Point Add(Ed25519Point left, Ed25519Point right)
        {
            var y1MinusX1 = FieldElement25519.Subtract(left.Y, left.X);
            var y2MinusX2 = FieldElement25519.Subtract(right.Y, right.X);
            var a = FieldElement25519.Multiply(y1MinusX1, y2MinusX2);
            var y1PlusX1 = FieldElement25519.Add(left.Y, left.X);
            var y2PlusX2 = FieldElement25519.Add(right.Y, right.X);
            var b = FieldElement25519.Multiply(y1PlusX1, y2PlusX2);
            var c = FieldElement25519.Multiply(
                FieldElement25519.FromUInt64(2),
                FieldElement25519.Multiply(curveD, FieldElement25519.Multiply(left.T, right.T)));
            var d = FieldElement25519.Multiply(FieldElement25519.FromUInt64(2), FieldElement25519.Multiply(left.Z, right.Z));
            var e = FieldElement25519.Subtract(b, a);
            var f = FieldElement25519.Subtract(d, c);
            var g = FieldElement25519.Add(d, c);
            var h = FieldElement25519.Add(b, a);

            return new Ed25519Point(
                FieldElement25519.Multiply(e, f),
                FieldElement25519.Multiply(g, h),
                FieldElement25519.Multiply(f, g),
                FieldElement25519.Multiply(e, h));
        }

        /// <summary>
        /// Doubles a point with the extended-coordinate formula.
        /// </summary>
        /// <param name="point">The point to double.</param>
        /// <returns>The point added to itself.</returns>
        public static Ed25519Point Double(Ed25519Point point)
        {
            var a = FieldElement25519.Square(point.X);
            var b = FieldElement25519.Square(point.Y);
            var c = FieldElement25519.Multiply(FieldElement25519.FromUInt64(2), FieldElement25519.Square(point.Z));
            var d = FieldElement25519.Negate(a);
            var xPlusY = FieldElement25519.Add(point.X, point.Y);
            var e = FieldElement25519.Subtract(FieldElement25519.Subtract(FieldElement25519.Square(xPlusY), a), b);
            var g = FieldElement25519.Add(d, b);
            var f = FieldElement25519.Subtract(g, c);
            var h = FieldElement25519.Subtract(d, b);

            return new Ed25519Point(
                FieldElement25519.Multiply(e, f),
                FieldElement25519.Multiply(g, h),
                FieldElement25519.Multiply(f, g),
                FieldElement25519.Multiply(e, h));
        }

        /// <summary>
        /// Multiplies a point by a 32-byte little-endian scalar with a fixed schedule.
        /// </summary>
        /// <param name="point">The point to scale.</param>
        /// <param name="scalar">The 32 byte little-endian scalar.</param>
        /// <returns>The scaled point.</returns>
        public static Ed25519Point Multiply(Ed25519Point point, ReadOnlySpan<byte> scalar)
        {
            if (scalar.Length != 32)
            {
                throw new ArgumentException("An Ed25519 scalar requires 32 bytes.", nameof(scalar));
            }

            var result = Identity;

            for (var bit = 255; bit >= 0; bit--)
            {
                var doubled = Double(result);
                var added = Add(doubled, point);
                var selectAdded = (ulong)((scalar[bit >> 3] >> (bit & 7)) & 1);
                result = ConditionalSelect(doubled, added, selectAdded);
            }

            return result;
        }

        /// <summary>
        /// Converts a strict, non-small-order Ed25519 point to an X25519 u-coordinate.
        /// </summary>
        /// <param name="encoded">The 32 byte encoded point.</param>
        /// <param name="destination">A span of 32 bytes to write the Montgomery u-coordinate into.</param>
        /// <returns><see langword="true"/> when the u-coordinate was written; <see langword="false"/> when the point has no Montgomery form.</returns>
        public static bool TryConvertToMontgomeryU(ReadOnlySpan<byte> encoded, Span<byte> destination)
        {
            if (destination.Length != 32)
            {
                throw new ArgumentException("An X25519 public key requires 32 bytes.", nameof(destination));
            }

            if (!TryDecode(encoded, out var point) || point.IsSmallOrder())
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }

            var y = FieldElement25519.Multiply(point.Y, FieldElement25519.Invert(point.Z));
            var denominator = FieldElement25519.Subtract(FieldElement25519.One, y);
            if (FieldElement25519.AreEqual(denominator, FieldElement25519.Zero))
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }

            FieldElement25519.Multiply(FieldElement25519.Add(FieldElement25519.One, y), FieldElement25519.Invert(denominator)).Encode(destination);
            return true;
        }

        /// <summary>
        /// Encodes the point in RFC 8032 compressed form.
        /// </summary>
        /// <param name="destination">A span of 32 bytes to write the encoding into.</param>
        public void Encode(Span<byte> destination)
        {
            if (destination.Length != 32)
            {
                throw new ArgumentException("An Ed25519 point requires 32 bytes.", nameof(destination));
            }

            var inverseZ = FieldElement25519.Invert(this.Z);
            var x = FieldElement25519.Multiply(this.X, inverseZ);
            var y = FieldElement25519.Multiply(this.Y, inverseZ);
            y.Encode(destination);

            if (FieldElement25519.IsNegative(x))
            {
                destination[31] |= 0x80;
            }
        }

        /// <summary>
        /// Determines whether the point is in the small cofactor subgroup.
        /// </summary>
        /// <returns><see langword="true"/> when the point has small order, which RFC 8032 requires a verifier to reject; <see langword="false"/> otherwise.</returns>
        public bool IsSmallOrder()
        {
            var point = this;

            for (var count = 0; count < 3; count++)
            {
                point = Double(point);
            }

            return FieldElement25519.AreEqual(point.X, FieldElement25519.Zero) &&
                FieldElement25519.AreEqual(point.Y, point.Z);
        }

        private static Ed25519Point ConditionalSelect(Ed25519Point left, Ed25519Point right, ulong selectRight)
        {
            return new Ed25519Point(
                FieldElement25519.ConditionalSelect(left.X, right.X, selectRight),
                FieldElement25519.ConditionalSelect(left.Y, right.Y, selectRight),
                FieldElement25519.ConditionalSelect(left.Z, right.Z, selectRight),
                FieldElement25519.ConditionalSelect(left.T, right.T, selectRight));
        }
    }
}
