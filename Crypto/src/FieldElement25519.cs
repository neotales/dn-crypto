using System.Buffers.Binary;

namespace Neotales.Crypto
{

    /// <summary>
    /// Represents a field element modulo 2^255 - 19 using five 51-bit limbs.
    /// </summary>
    /// <remarks>
    /// This internal kernel is intended for fixed-schedule Curve25519 arithmetic.
    /// It does not expose a public key-agreement API.
    /// </remarks>
    internal struct FieldElement25519
    {
        private const ulong Mask = (1UL << 51) - 1;
        private static readonly FieldElement25519 sqrtMinusOne = new(1718705420411056, 234908883556509, 2233514472574048, 2117202627021982, 765476049583133);

        private ulong l0;
        private ulong l1;
        private ulong l2;
        private ulong l3;
        private ulong l4;

        /// <summary>
        /// Initializes a new instance of the <see cref="FieldElement25519"/> struct
        /// from five limbs.
        /// </summary>
        /// <param name="l0">The low 51 bits of limb 0.</param>
        /// <param name="l1">The low 51 bits of limb 1.</param>
        /// <param name="l2">The low 51 bits of limb 2.</param>
        /// <param name="l3">The low 51 bits of limb 3.</param>
        /// <param name="l4">The low 51 bits of limb 4, which holds the top 52 bits.</param>
        /// <remarks>
        /// The limbs are not reduced. The arithmetic in this struct reduces as it goes,
        /// so a caller that mixes limbs from two sources has to reduce first.
        /// </remarks>
        internal FieldElement25519(ulong l0, ulong l1, ulong l2, ulong l3, ulong l4)
        {
            this.l0 = l0;
            this.l1 = l1;
            this.l2 = l2;
            this.l3 = l3;
            this.l4 = l4;
        }

        /// <summary>Gets the additive identity.</summary>
        public static FieldElement25519 Zero
        {
            get
            {
                return default;
            }
        }

        /// <summary>Gets the multiplicative identity.</summary>
        public static FieldElement25519 One
        {
            get
            {
                return new FieldElement25519(1, 0, 0, 0, 0);
            }
        }

        /// <summary>
        /// Decodes a canonical, little-endian field element.
        /// </summary>
        /// <param name="encoded">The 32 byte little-endian field element.</param>
        /// <param name="value">Receives the element on success, and zero on failure.</param>
        /// <returns><see langword="true"/> when the bytes are a canonical encoding below the field prime; <see langword="false"/> otherwise.</returns>
        public static bool TryDecodeCanonical(ReadOnlySpan<byte> encoded, out FieldElement25519 value)
        {
            if (encoded.Length != 32 || !IsCanonical(encoded))
            {
                value = default;
                return false;
            }

            value = DecodeReduced(encoded);
            return true;
        }

        /// <summary>
        /// Decodes an RFC 7748 u-coordinate, masking its unused high bit.
        /// </summary>
        /// <param name="encoded">The 32 byte encoding. The top bit is ignored, as RFC 7748 requires for a u-coordinate.</param>
        /// <returns>The field element.</returns>
        public static FieldElement25519 DecodeReduced(ReadOnlySpan<byte> encoded)
        {
            if (encoded.Length != 32)
            {
                throw new ArgumentException("A field element requires 32 bytes.", nameof(encoded));
            }

            return Normalize(new FieldElement25519(
                BinaryPrimitives.ReadUInt64LittleEndian(encoded) & Mask,
                (BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(6, 8)) >> 3) & Mask,
                (BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(12, 8)) >> 6) & Mask,
                (BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(19, 8)) >> 1) & Mask,
                (BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(24, 8)) >> 12) & Mask));
        }

        /// <summary>
        /// Adds two field elements.
        /// </summary>
        /// <param name="left">The left addend.</param>
        /// <param name="right">The right addend.</param>
        /// <returns>The sum, reduced.</returns>
        public static FieldElement25519 Add(FieldElement25519 left, FieldElement25519 right)
        {
            return Normalize(new FieldElement25519(
                left.l0 + right.l0,
                left.l1 + right.l1,
                left.l2 + right.l2,
                left.l3 + right.l3,
                left.l4 + right.l4));
        }

        /// <summary>
        /// Creates a field element from a small integer.
        /// </summary>
        /// <param name="value">The value to represent.</param>
        /// <returns>The field element equal to <paramref name="value"/>.</returns>
        public static FieldElement25519 FromUInt64(ulong value)
        {
            return Normalize(new FieldElement25519(value, 0, 0, 0, 0));
        }

        /// <summary>
        /// Negates a field element.
        /// </summary>
        /// <param name="value">The element to negate.</param>
        /// <returns>The additive inverse of <paramref name="value"/>.</returns>
        public static FieldElement25519 Negate(FieldElement25519 value)
        {
            return Subtract(Zero, value);
        }

        /// <summary>
        /// Subtracts two field elements.
        /// </summary>
        /// <param name="left">The value to subtract from.</param>
        /// <param name="right">The value to subtract.</param>
        /// <returns>The difference, reduced.</returns>
        public static FieldElement25519 Subtract(FieldElement25519 left, FieldElement25519 right)
        {
            return Normalize(new FieldElement25519(
                left.l0 + (2 * (Mask - 18)) - right.l0,
                left.l1 + (2 * Mask) - right.l1,
                left.l2 + (2 * Mask) - right.l2,
                left.l3 + (2 * Mask) - right.l3,
                left.l4 + (2 * Mask) - right.l4));
        }

        /// <summary>
        /// Multiplies two field elements.
        /// </summary>
        /// <param name="left">The left multiplicand.</param>
        /// <param name="right">The right multiplicand.</param>
        /// <returns>The product, reduced.</returns>
        public static FieldElement25519 Multiply(FieldElement25519 left, FieldElement25519 right)
        {
            UInt128 t0 = ((UInt128)left.l0 * right.l0) +
                (19 * (((UInt128)left.l1 * right.l4) + ((UInt128)left.l2 * right.l3) +
                    ((UInt128)left.l3 * right.l2) + ((UInt128)left.l4 * right.l1)));
            UInt128 t1 = ((UInt128)left.l0 * right.l1) + ((UInt128)left.l1 * right.l0) +
                (19 * (((UInt128)left.l2 * right.l4) + ((UInt128)left.l3 * right.l3) +
                    ((UInt128)left.l4 * right.l2)));
            UInt128 t2 = ((UInt128)left.l0 * right.l2) + ((UInt128)left.l1 * right.l1) +
                ((UInt128)left.l2 * right.l0) +
                (19 * (((UInt128)left.l3 * right.l4) + ((UInt128)left.l4 * right.l3)));
            UInt128 t3 = ((UInt128)left.l0 * right.l3) + ((UInt128)left.l1 * right.l2) +
                ((UInt128)left.l2 * right.l1) + ((UInt128)left.l3 * right.l0) +
                (19 * ((UInt128)left.l4 * right.l4));
            UInt128 t4 = ((UInt128)left.l0 * right.l4) + ((UInt128)left.l1 * right.l3) +
                ((UInt128)left.l2 * right.l2) + ((UInt128)left.l3 * right.l1) +
                ((UInt128)left.l4 * right.l0);

            var c0 = t0 >> 51;
            t0 &= Mask;
            t1 += c0;
            var c1 = t1 >> 51;
            t1 &= Mask;
            t2 += c1;
            var c2 = t2 >> 51;
            t2 &= Mask;
            t3 += c2;
            var c3 = t3 >> 51;
            t3 &= Mask;
            t4 += c3;
            var c4 = t4 >> 51;
            t4 &= Mask;
            t0 += c4 * 19;

            return Normalize(new FieldElement25519((ulong)t0, (ulong)t1, (ulong)t2, (ulong)t3, (ulong)t4));
        }

        /// <summary>
        /// Squares a field element.
        /// </summary>
        /// <param name="value">The element to square.</param>
        /// <returns>The square of <paramref name="value"/>.</returns>
        public static FieldElement25519 Square(FieldElement25519 value)
        {
            return Multiply(value, value);
        }

        /// <summary>
        /// Computes the multiplicative inverse with a fixed public exponent schedule.
        /// </summary>
        /// <param name="value">The element to invert. Zero inverts to zero.</param>
        /// <returns>The multiplicative inverse of <paramref name="value"/>.</returns>
        public static FieldElement25519 Invert(FieldElement25519 value)
        {
            var result = One;

            for (var bit = 254; bit >= 0; bit--)
            {
                result = Square(result);
                if (bit >= 5 || bit is 3 or 1 or 0)
                {
                    result = Multiply(result, value);
                }
            }

            return result;
        }

        /// <summary>
        /// Attempts to calculate a square root in the field.
        /// </summary>
        /// <remarks>
        /// The result has no chosen sign. Callers that encode Edwards points must choose
        /// the sign required by their encoding after this method returns.
        /// </remarks>
        /// <param name="value">The element to take the square root of.</param>
        /// <param name="root">Receives a square root on success, and one on failure.</param>
        /// <returns><see langword="true"/> when <paramref name="value"/> is a quadratic residue; <see langword="false"/> otherwise.</returns>
        public static bool TrySqrt(FieldElement25519 value, out FieldElement25519 root)
        {
            root = One;

            // (p + 3) / 8 = 2^252 - 2. The exponent bits 251 through 1 are one.
            for (var bit = 251; bit >= 0; bit--)
            {
                root = Square(root);
                if (bit != 0)
                {
                    root = Multiply(root, value);
                }
            }

            if (AreEqual(Square(root), value))
            {
                return true;
            }

            root = Multiply(root, sqrtMinusOne);
            if (AreEqual(Square(root), value))
            {
                return true;
            }

            root = default;
            return false;
        }

        /// <summary>
        /// Swaps two field elements when <paramref name="swap"/> is one.
        /// </summary>
        /// <param name="left">The first value, which is swapped with the second when <paramref name="swap"/> is odd.</param>
        /// <param name="right">The second value, which is swapped with the first when <paramref name="swap"/> is odd.</param>
        /// <param name="swap">A mask. The low bit decides whether the two are exchanged; the other bits are ignored.</param>
        public static void ConditionalSwap(ref FieldElement25519 left, ref FieldElement25519 right, ulong swap)
        {
            var mask = 0UL - (swap & 1);
            Swap(ref left.l0, ref right.l0, mask);
            Swap(ref left.l1, ref right.l1, mask);
            Swap(ref left.l2, ref right.l2, mask);
            Swap(ref left.l3, ref right.l3, mask);
            Swap(ref left.l4, ref right.l4, mask);
        }

        /// <summary>
        /// Selects the right field element when <paramref name="selectRight"/> is one.
        /// </summary>
        /// <param name="left">The value to select when the mask is zero.</param>
        /// <param name="right">The value to select when the mask is odd.</param>
        /// <param name="selectRight">A mask. The low bit decides which value is returned; the other bits are ignored.</param>
        /// <returns><paramref name="right"/> when the mask is odd, otherwise <paramref name="left"/>.</returns>
        public static FieldElement25519 ConditionalSelect(FieldElement25519 left, FieldElement25519 right, ulong selectRight)
        {
            var mask = 0UL - (selectRight & 1);
            return new FieldElement25519(
                (left.l0 & ~mask) | (right.l0 & mask),
                (left.l1 & ~mask) | (right.l1 & mask),
                (left.l2 & ~mask) | (right.l2 & mask),
                (left.l3 & ~mask) | (right.l3 & mask),
                (left.l4 & ~mask) | (right.l4 & mask));
        }

        /// <summary>
        /// Compares two field elements in canonical encoding.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns><see langword="true"/> when the two are the same element; <see langword="false"/> otherwise.</returns>
        public static bool AreEqual(FieldElement25519 left, FieldElement25519 right)
        {
            Span<byte> leftEncoded = stackalloc byte[32];
            Span<byte> rightEncoded = stackalloc byte[32];
            left.Encode(leftEncoded);
            right.Encode(rightEncoded);
            return System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(leftEncoded, rightEncoded);
        }

        /// <summary>
        /// Determines whether the canonical field encoding has an odd low bit.
        /// </summary>
        /// <param name="value">The element to test.</param>
        /// <returns><see langword="true"/> when the canonical encoding of <paramref name="value"/> has its low bit set; <see langword="false"/> otherwise.</returns>
        public static bool IsNegative(FieldElement25519 value)
        {
            Span<byte> encoded = stackalloc byte[32];
            value.Encode(encoded);
            return (encoded[0] & 1) != 0;
        }

        /// <summary>
        /// Encodes the field element in canonical, little-endian form.
        /// </summary>
        /// <param name="destination">A span of 32 bytes to write the canonical little-endian encoding into.</param>
        public readonly void Encode(Span<byte> destination)
        {
            if (destination.Length != 32)
            {
                throw new ArgumentException("A field element requires 32 bytes.", nameof(destination));
            }

            var value = Normalize(this);
            BinaryPrimitives.WriteUInt64LittleEndian(destination, value.l0 | (value.l1 << 51));
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(8, 8), (value.l1 >> 13) | (value.l2 << 38));
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(16, 8), (value.l2 >> 26) | (value.l3 << 25));
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(24, 8), (value.l3 >> 39) | (value.l4 << 12));
        }

        private static FieldElement25519 Normalize(FieldElement25519 value)
        {
            var c0 = value.l0 >> 51;
            value.l0 &= Mask;
            value.l1 += c0;
            var c1 = value.l1 >> 51;
            value.l1 &= Mask;
            value.l2 += c1;
            var c2 = value.l2 >> 51;
            value.l2 &= Mask;
            value.l3 += c2;
            var c3 = value.l3 >> 51;
            value.l3 &= Mask;
            value.l4 += c3;
            var c4 = value.l4 >> 51;
            value.l4 &= Mask;
            value.l0 += c4 * 19;
            c0 = value.l0 >> 51;
            value.l0 &= Mask;
            value.l1 += c0;

            var quotient = (value.l0 + 19) >> 51;
            quotient = (value.l1 + quotient) >> 51;
            quotient = (value.l2 + quotient) >> 51;
            quotient = (value.l3 + quotient) >> 51;
            quotient = (value.l4 + quotient) >> 51;

            value.l0 += quotient * 19;
            c0 = value.l0 >> 51;
            value.l0 &= Mask;
            value.l1 += c0;
            c1 = value.l1 >> 51;
            value.l1 &= Mask;
            value.l2 += c1;
            c2 = value.l2 >> 51;
            value.l2 &= Mask;
            value.l3 += c2;
            c3 = value.l3 >> 51;
            value.l3 &= Mask;
            value.l4 += c3;
            value.l4 &= Mask;
            return value;
        }

        private static bool IsCanonical(ReadOnlySpan<byte> encoded)
        {
            if ((encoded[31] & 0x80) != 0)
            {
                return false;
            }

            for (var index = 30; index > 0; index--)
            {
                if (encoded[index] != byte.MaxValue)
                {
                    return encoded[index] < byte.MaxValue;
                }
            }

            return encoded[0] < 0xed;
        }

        private static void Swap(ref ulong left, ref ulong right, ulong mask)
        {
            var difference = mask & (left ^ right);
            left ^= difference;
            right ^= difference;
        }
    }
}
