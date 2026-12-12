using System.Buffers.Binary;

namespace Neotales.Crypto
{

    /// <summary>
    /// Represents a canonical Ed25519 scalar modulo the group order.
    /// </summary>
    internal struct Ed25519Scalar
    {
        private const ulong Order0 = 0x5812631A5CF5D3ED;
        private const ulong Order1 = 0x14DEF9DEA2F79CD6;
        private const ulong Order2 = 0;
        private const ulong Order3 = 0x1000000000000000;

        private ulong l0;
        private ulong l1;
        private ulong l2;
        private ulong l3;

        private Ed25519Scalar(ulong l0, ulong l1, ulong l2, ulong l3)
        {
            this.l0 = l0;
            this.l1 = l1;
            this.l2 = l2;
            this.l3 = l3;
        }

        /// <summary>
        /// Decodes a canonical, little-endian scalar.
        /// </summary>
        /// <param name="encoded">The 32 byte little-endian scalar.</param>
        /// <param name="scalar">Receives the scalar on success, and the default on failure.</param>
        /// <returns><see langword="true"/> when the bytes are a canonical scalar below the group order; <see langword="false"/> otherwise.</returns>
        public static bool TryDecodeCanonical(ReadOnlySpan<byte> encoded, out Ed25519Scalar scalar)
        {
            if (encoded.Length != 32)
            {
                scalar = default;
                return false;
            }

            scalar = new Ed25519Scalar(
                BinaryPrimitives.ReadUInt64LittleEndian(encoded),
                BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(8, 8)),
                BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(16, 8)),
                BinaryPrimitives.ReadUInt64LittleEndian(encoded.Slice(24, 8)));

            if (!IsLessThanOrder(scalar))
            {
                scalar = default;
                return false;
            }

            return true;
        }

        /// <summary>
        /// Reduces a 64-byte little-endian integer modulo the Ed25519 group order.
        /// </summary>
        /// <param name="wide">The 64 byte product to reduce.</param>
        /// <returns>The product reduced below the group order.</returns>
        public static Ed25519Scalar ReduceWide(ReadOnlySpan<byte> wide)
        {
            if (wide.Length != 64)
            {
                throw new ArgumentException("An Ed25519 wide scalar requires 64 bytes.", nameof(wide));
            }

            var remainder = default(Ed25519Scalar);

            for (var bit = 511; bit >= 0; bit--)
            {
                var inputBit = (ulong)((wide[bit >> 3] >> (bit & 7)) & 1);
                remainder.ShiftLeft(inputBit);
                var reduced = SubtractOrder(remainder, out var borrow);
                remainder = Select(reduced, remainder, 0UL - (1UL - borrow));
            }

            return remainder;
        }

        /// <summary>
        /// Reduces a 32-byte little-endian integer modulo the Ed25519 group order.
        /// </summary>
        /// <param name="value">The 32 byte scalar to reduce.</param>
        /// <returns>The scalar reduced below the group order.</returns>
        public static Ed25519Scalar Reduce(ReadOnlySpan<byte> value)
        {
            if (value.Length != 32)
            {
                throw new ArgumentException("An Ed25519 scalar requires 32 bytes.", nameof(value));
            }

            Span<byte> wide = stackalloc byte[64];
            value.CopyTo(wide);
            return ReduceWide(wide);
        }

        /// <summary>
        /// Computes <c>left * right + add</c> modulo the Ed25519 group order.
        /// </summary>
        /// <param name="left">The left multiplicand.</param>
        /// <param name="right">The right multiplicand.</param>
        /// <param name="add">The value to add to the product.</param>
        /// <returns>The sum of the product and the addend, reduced below the group order.</returns>
        public static Ed25519Scalar MultiplyAdd(Ed25519Scalar left, Ed25519Scalar right, Ed25519Scalar add)
        {
            var result = default(Ed25519Scalar);

            for (var bit = 255; bit >= 0; bit--)
            {
                result = Add(result, result);
                var withLeft = Add(result, left);
                var mask = 0UL - right.GetBit(bit);
                result = Select(withLeft, result, mask);
            }

            return Add(result, add);
        }

        /// <summary>
        /// Encodes this canonical scalar in little-endian form.
        /// </summary>
        /// <param name="destination">A span of 32 bytes to write the little-endian encoding into.</param>
        public readonly void Encode(Span<byte> destination)
        {
            if (destination.Length != 32)
            {
                throw new ArgumentException("An Ed25519 scalar requires 32 bytes.", nameof(destination));
            }

            BinaryPrimitives.WriteUInt64LittleEndian(destination, this.l0);
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(8, 8), this.l1);
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(16, 8), this.l2);
            BinaryPrimitives.WriteUInt64LittleEndian(destination.Slice(24, 8), this.l3);
        }

        /// <summary>
        /// Clears scalar limbs that may contain private signing material.
        /// </summary>
        public void Clear()
        {
            this.l0 = 0;
            this.l1 = 0;
            this.l2 = 0;
            this.l3 = 0;
        }

        private static bool IsLessThanOrder(Ed25519Scalar value)
        {
            _ = SubtractOrder(value, out var borrow);
            return borrow == 1;
        }

        private static Ed25519Scalar Add(Ed25519Scalar left, Ed25519Scalar right)
        {
            var r0 = AddWithCarry(left.l0, right.l0, 0, out var c0);
            var r1 = AddWithCarry(left.l1, right.l1, c0, out var c1);
            var r2 = AddWithCarry(left.l2, right.l2, c1, out var c2);
            var r3 = AddWithCarry(left.l3, right.l3, c2, out _);
            var sum = new Ed25519Scalar(r0, r1, r2, r3);
            var reduced = SubtractOrder(sum, out var borrow);
            return Select(reduced, sum, 0UL - (1UL - borrow));
        }

        private static ulong AddWithCarry(ulong left, ulong right, ulong carry, out ulong carryOut)
        {
            var sum = left + right;
            var firstCarry = sum < left ? 1UL : 0UL;
            var result = sum + carry;
            var secondCarry = result < sum ? 1UL : 0UL;
            carryOut = firstCarry | secondCarry;
            return result;
        }

        private static Ed25519Scalar Select(Ed25519Scalar left, Ed25519Scalar right, ulong mask)
        {
            return new Ed25519Scalar(
                (left.l0 & mask) | (right.l0 & ~mask),
                (left.l1 & mask) | (right.l1 & ~mask),
                (left.l2 & mask) | (right.l2 & ~mask),
                (left.l3 & mask) | (right.l3 & ~mask));
        }

        private static Ed25519Scalar SubtractOrder(Ed25519Scalar value, out ulong borrow)
        {
            var r0 = value.l0 - Order0;
            var b0 = value.l0 < Order0 ? 1UL : 0UL;
            var order1 = Order1 + b0;
            var r1 = value.l1 - order1;
            var b1 = value.l1 < order1 ? 1UL : 0UL;
            var order2 = Order2 + b1;
            var r2 = value.l2 - order2;
            var b2 = value.l2 < order2 ? 1UL : 0UL;
            var order3 = Order3 + b2;
            var r3 = value.l3 - order3;
            borrow = value.l3 < order3 ? 1UL : 0UL;
            return new Ed25519Scalar(r0, r1, r2, r3);
        }

        private readonly ulong GetBit(int bit)
        {
            return bit switch
            {
                < 64 => (this.l0 >> bit) & 1,
                < 128 => (this.l1 >> (bit - 64)) & 1,
                < 192 => (this.l2 >> (bit - 128)) & 1,
                _ => (this.l3 >> (bit - 192)) & 1,
            };
        }

        private void ShiftLeft(ulong bit)
        {
            var carry0 = this.l0 >> 63;
            var carry1 = this.l1 >> 63;
            var carry2 = this.l2 >> 63;
            this.l0 = (this.l0 << 1) | bit;
            this.l1 = (this.l1 << 1) | carry0;
            this.l2 = (this.l2 << 1) | carry1;
            this.l3 = (this.l3 << 1) | carry2;
        }
    }
}
