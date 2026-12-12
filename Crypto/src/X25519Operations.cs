using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// Contains internal RFC 7748 X25519 operations pending public API review.
    /// </summary>
    /// <remarks>
    /// Callers should use <see cref="KeyAgreement"/> rather than this type.
    /// The implementation stays internal until the public curve API is reviewed.
    /// Peer u-coordinates are decoded with RFC 7748 reduction
    /// (<c>DecodeReduced</c>), not a strict canonical-only check, so age and
    /// OpenSSH vectors that send any 32-byte encoding continue to interoperate.
    /// </remarks>
    internal static class X25519Operations
    {
        private static readonly FieldElement25519 a24 = FieldElement25519.FromUInt64(121665);

        /// <summary>
        /// Attempts to derive a nonzero X25519 shared secret.
        /// </summary>
        /// <param name="scalar">The 32 byte private scalar, which is clamped as RFC 7748 requires.</param>
        /// <param name="uCoordinate">The peer's 32 byte public u-coordinate. Its high bit is ignored.</param>
        /// <param name="destination">A span the size of the shared secret to write it into.</param>
        /// <returns><see langword="true"/> when the shared secret was written; <see langword="false"/> when the peer key is a low order point and no secret exists.</returns>
        public static bool TryDeriveSharedSecret(ReadOnlySpan<byte> scalar, ReadOnlySpan<byte> uCoordinate, Span<byte> destination)
        {
            if (scalar.Length != 32)
            {
                throw new ArgumentException("An X25519 scalar requires 32 bytes.", nameof(scalar));
            }

            if (uCoordinate.Length != 32)
            {
                throw new ArgumentException("An X25519 u-coordinate requires 32 bytes.", nameof(uCoordinate));
            }

            if (destination.Length != 32)
            {
                throw new ArgumentException("An X25519 shared secret requires 32 bytes.", nameof(destination));
            }

            Span<byte> clampedScalar = stackalloc byte[32];
            FieldElement25519 x1 = default;
            FieldElement25519 x2 = default;
            FieldElement25519 z2 = default;
            FieldElement25519 x3 = default;
            FieldElement25519 z3 = default;

            try
            {
                scalar.CopyTo(clampedScalar);
                clampedScalar[0] &= 248;
                clampedScalar[31] &= 127;
                clampedScalar[31] |= 64;

                x1 = FieldElement25519.DecodeReduced(uCoordinate);
                x2 = FieldElement25519.One;
                z2 = FieldElement25519.Zero;
                x3 = x1;
                z3 = FieldElement25519.One;
                ulong swap = 0;

                for (var bitIndex = 254; bitIndex >= 0; bitIndex--)
                {
                    var bit = (ulong)((clampedScalar[bitIndex >> 3] >> (bitIndex & 7)) & 1);
                    swap ^= bit;
                    FieldElement25519.ConditionalSwap(ref x2, ref x3, swap);
                    FieldElement25519.ConditionalSwap(ref z2, ref z3, swap);
                    swap = bit;

                    var a = FieldElement25519.Add(x2, z2);
                    var aa = FieldElement25519.Square(a);
                    var b = FieldElement25519.Subtract(x2, z2);
                    var bb = FieldElement25519.Square(b);
                    var e = FieldElement25519.Subtract(aa, bb);
                    var c = FieldElement25519.Add(x3, z3);
                    var d = FieldElement25519.Subtract(x3, z3);
                    var da = FieldElement25519.Multiply(d, a);
                    var cb = FieldElement25519.Multiply(c, b);
                    x3 = FieldElement25519.Square(FieldElement25519.Add(da, cb));
                    z3 = FieldElement25519.Multiply(x1, FieldElement25519.Square(FieldElement25519.Subtract(da, cb)));
                    x2 = FieldElement25519.Multiply(aa, bb);
                    z2 = FieldElement25519.Multiply(e, FieldElement25519.Add(aa, FieldElement25519.Multiply(a24, e)));
                }

                FieldElement25519.ConditionalSwap(ref x2, ref x3, swap);
                FieldElement25519.ConditionalSwap(ref z2, ref z3, swap);
                FieldElement25519.Multiply(x2, FieldElement25519.Invert(z2)).Encode(destination);

                byte nonzero = 0;
                foreach (var value in destination)
                {
                    nonzero |= value;
                }

                if (nonzero != 0)
                {
                    return true;
                }

                CryptographicOperations.ZeroMemory(destination);
                return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(clampedScalar);
                x1 = default;
                x2 = default;
                z2 = default;
                x3 = default;
                z3 = default;
            }
        }
    }
}
