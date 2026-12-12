using System.Numerics;

namespace Neotales.Crypto.Tests
{

    public class Ed25519ScalarTests
    {
        private static readonly BigInteger groupOrder = new(
            Convert.FromHexString("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED"),
            isUnsigned: true,
            isBigEndian: true);

        [Fact]
        public void TryDecodeCanonical_Accepts_Order_Minus_One_And_Rejects_Order()
        {
            var orderMinusOne = Encode(groupOrder - 1, 32);
            var order = Encode(groupOrder, 32);
            var maximum = Enumerable.Repeat(byte.MaxValue, 32).ToArray();

            Assert.True(Ed25519Scalar.TryDecodeCanonical(orderMinusOne, out var scalar));
            Assert.Equal(groupOrder - 1, Decode(scalar));
            Assert.False(Ed25519Scalar.TryDecodeCanonical(order, out _));
            Assert.False(Ed25519Scalar.TryDecodeCanonical(maximum, out _));
        }

        [Fact]
        public void ReduceWide_Matches_BigInteger_Oracle()
        {
            var random = new Random(8032);

            for (var index = 0; index < 32; index++)
            {
                var wide = new byte[64];
                random.NextBytes(wide);
                var expected = new BigInteger(wide, isUnsigned: true, isBigEndian: false) % groupOrder;

                Assert.Equal(expected, Decode(Ed25519Scalar.ReduceWide(wide)));
            }
        }

        [Fact]
        public void ReduceWide_Uses_No_Heap_Allocation()
        {
            var wide = Enumerable.Repeat((byte)0xa5, 64).ToArray();
            _ = Ed25519Scalar.ReduceWide(wide);

            var before = GC.GetAllocatedBytesForCurrentThread();
            _ = Ed25519Scalar.ReduceWide(wide);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0, allocated);
        }

        [Fact]
        public void MultiplyAdd_Matches_BigInteger_Oracle()
        {
            var random = new Random(8033);

            for (var index = 0; index < 32; index++)
            {
                var left = NextScalar(random, out var leftInteger);
                var right = NextScalar(random, out var rightInteger);
                var add = NextScalar(random, out var addInteger);

                Assert.Equal(
                    (leftInteger * rightInteger + addInteger) % groupOrder,
                    Decode(Ed25519Scalar.MultiplyAdd(left, right, add)));
            }
        }

        [Fact]
        public void MultiplyAdd_Uses_No_Heap_Allocation()
        {
            var wide = Enumerable.Repeat((byte)0xa5, 64).ToArray();
            var left = Ed25519Scalar.ReduceWide(wide);
            var right = Ed25519Scalar.ReduceWide(wide);
            var add = Ed25519Scalar.ReduceWide(wide);
            _ = Ed25519Scalar.MultiplyAdd(left, right, add);

            var before = GC.GetAllocatedBytesForCurrentThread();
            _ = Ed25519Scalar.MultiplyAdd(left, right, add);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(0, allocated);
        }

        private static BigInteger Decode(Ed25519Scalar scalar)
        {
            Span<byte> encoded = stackalloc byte[32];
            scalar.Encode(encoded);
            return new BigInteger(encoded, isUnsigned: true, isBigEndian: false);
        }

        private static Ed25519Scalar NextScalar(Random random, out BigInteger value)
        {
            var wide = new byte[64];
            random.NextBytes(wide);
            value = new BigInteger(wide, isUnsigned: true, isBigEndian: false) % groupOrder;
            return Ed25519Scalar.ReduceWide(wide);
        }

        private static byte[] Encode(BigInteger value, int length)
        {
            var encoded = value.ToByteArray(isUnsigned: true, isBigEndian: false);
            Array.Resize(ref encoded, length);
            return encoded;
        }
    }

}
