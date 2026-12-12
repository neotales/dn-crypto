using System.Numerics;

namespace Neotales.Crypto.Tests
{

    public class FieldElement25519Tests
    {
        private static readonly BigInteger fieldPrime = (BigInteger.One << 255) - 19;

        [Fact]
        public void TryDecodeCanonical_Rejects_Noncanonical_Encodings()
        {
            var zero = new byte[32];
            var one = new byte[32];
            one[0] = 1;
            var primeMinusOne = EncodeInteger(fieldPrime - 1);
            var prime = EncodeInteger(fieldPrime);
            var maximum = Enumerable.Repeat(byte.MaxValue, 32).ToArray();
            maximum[31] = 0x7f;

            Assert.True(FieldElement25519.TryDecodeCanonical(zero, out _));
            Assert.True(FieldElement25519.TryDecodeCanonical(one, out _));
            Assert.True(FieldElement25519.TryDecodeCanonical(primeMinusOne, out var value));
            AssertFieldEquals(fieldPrime - 1, value);
            Assert.False(FieldElement25519.TryDecodeCanonical(prime, out _));
            Assert.False(FieldElement25519.TryDecodeCanonical(maximum, out _));
        }

        [Fact]
        public void Arithmetic_Matches_BigInteger_Oracle()
        {
            var random = new Random(7748);

            for (var index = 0; index < 32; index++)
            {
                var left = NextFieldElement(random, out var leftInteger);
                var right = NextFieldElement(random, out var rightInteger);

                AssertFieldEquals(Mod(leftInteger + rightInteger), FieldElement25519.Add(left, right));
                AssertFieldEquals(Mod(leftInteger - rightInteger), FieldElement25519.Subtract(left, right));
                AssertFieldEquals(Mod(leftInteger * rightInteger), FieldElement25519.Multiply(left, right));
                AssertFieldEquals(Mod(leftInteger * leftInteger), FieldElement25519.Square(left));

                if (leftInteger != BigInteger.Zero)
                {
                    AssertFieldEquals(BigInteger.ModPow(leftInteger, fieldPrime - 2, fieldPrime), FieldElement25519.Invert(left));
                }
            }
        }

        [Fact]
        public void ConditionalSwap_Uses_A_Branchless_Bit_Mask()
        {
            var left = Decode(EncodeInteger(1));
            var right = Decode(EncodeInteger(2));

            FieldElement25519.ConditionalSwap(ref left, ref right, 0);
            AssertFieldEquals(1, left);
            AssertFieldEquals(2, right);

            FieldElement25519.ConditionalSwap(ref left, ref right, 1);
            AssertFieldEquals(2, left);
            AssertFieldEquals(1, right);
        }

        [Fact]
        public void Negate_Equality_And_ConditionalSelect_Match_Field_Arithmetic()
        {
            var one = Decode(EncodeInteger(1));
            var two = Decode(EncodeInteger(2));
            var negativeOne = FieldElement25519.Negate(one);

            AssertFieldEquals(fieldPrime - 1, negativeOne);
            Assert.True(FieldElement25519.AreEqual(one, one));
            Assert.False(FieldElement25519.AreEqual(one, two));
            Assert.True(FieldElement25519.IsNegative(one));
            Assert.False(FieldElement25519.IsNegative(two));
            AssertFieldEquals(1, FieldElement25519.ConditionalSelect(one, two, 0));
            AssertFieldEquals(2, FieldElement25519.ConditionalSelect(one, two, 1));
        }

        [Fact]
        public void TrySqrt_ReturnsRootForSquares_AndRejectsNonResidues()
        {
            var random = new Random(923);

            for (var count = 0; count < 32; count++)
            {
                var input = NextFieldElement(random, out _);
                var square = FieldElement25519.Square(input);

                Assert.True(FieldElement25519.TrySqrt(square, out var root));
                Assert.True(FieldElement25519.AreEqual(square, FieldElement25519.Square(root)));
            }

            var two = FieldElement25519.FromUInt64(2);
            Assert.False(FieldElement25519.TrySqrt(two, out _));
        }

        [Theory]
        [InlineData(
            "A546E36BF0527C9D3B16154B82465EDD62144C0AC1FC5A18506A2244BA449AC4",
            "E6DB6867583030DB3594C1A424B15F7C726624EC26B3353B10A903A6D0AB1C4C",
            "C3DA55379DE9C6908E94EA4DF28D084F32ECCF03491C71F754B4075577A28552")]
        [InlineData(
            "4B66E9D4D1B4673C5AD22691957D6AF5C11B6421E0EA01D42CA4169E7918BA0D",
            "E5210F12786811D3F4B7959D0538AE2C31DBE7106FC03C3EFC4CD549C715A493",
            "95CBDE9476E8907D7AADE45CB4B873F88B595A68799FA152E6F8F7647AAC7957")]
        public void X25519_Matches_Rfc7748_Vector(string scalarHex, string uCoordinateHex, string expectedHex)
        {
            var sharedSecret = new byte[32];

            Assert.True(X25519Operations.TryDeriveSharedSecret(Convert.FromHexString(scalarHex), Convert.FromHexString(uCoordinateHex), sharedSecret));
            Assert.Equal(Convert.FromHexString(expectedHex), sharedSecret);
        }

        [Fact]
        public void X25519_Rejects_An_AllZero_Shared_Secret()
        {
            var sharedSecret = Enumerable.Repeat((byte)0xa5, 32).ToArray();

            Assert.False(X25519Operations.TryDeriveSharedSecret(new byte[32], new byte[32], sharedSecret));
            Assert.Equal(new byte[32], sharedSecret);
        }

        [Theory]
        [InlineData(1, "422C8E7A6227D7BCA1350B3E2BB7279F7897B87BB6854B783C60E80311AE3079")]
        [InlineData(1000, "684CF59BA83309552800EF566F2F4D3C1C3887C49360E3875F2EB94D99532C51")]
        public void X25519_Matches_Rfc7748_Iterated_Vector(int iterations, string expectedHex)
        {
            var scalar = new byte[32];
            scalar[0] = 9;
            var uCoordinate = scalar.ToArray();
            var output = new byte[32];

            for (var index = 0; index < iterations; index++)
            {
                Assert.True(X25519Operations.TryDeriveSharedSecret(scalar, uCoordinate, output));
                uCoordinate = scalar;
                scalar = [.. output];
            }

            Assert.Equal(Convert.FromHexString(expectedHex), scalar);
        }

        private static FieldElement25519 NextFieldElement(Random random, out BigInteger value)
        {
            var bytes = new byte[32];
            random.NextBytes(bytes);
            bytes[31] &= 0x7f;
            value = Mod(new BigInteger(bytes, isUnsigned: true, isBigEndian: false));
            return Decode(EncodeInteger(value));
        }

        private static FieldElement25519 Decode(byte[] encoded)
        {
            Assert.True(FieldElement25519.TryDecodeCanonical(encoded, out var value));
            return value;
        }

        private static void AssertFieldEquals(BigInteger expected, FieldElement25519 actual)
        {
            Span<byte> encoded = stackalloc byte[32];
            actual.Encode(encoded);
            var value = new BigInteger(encoded, isUnsigned: true, isBigEndian: false);

            Assert.Equal(Mod(expected), value);
        }

        private static byte[] EncodeInteger(BigInteger value)
        {
            var encoded = value.ToByteArray(isUnsigned: true, isBigEndian: false);
            Array.Resize(ref encoded, 32);
            return encoded;
        }

        private static BigInteger Mod(BigInteger value)
        {
            value %= fieldPrime;
            return value < BigInteger.Zero ? value + fieldPrime : value;
        }
    }

}
