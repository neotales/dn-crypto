namespace Neotales.Crypto.Tests
{

    public class Ed25519PointTests
    {
        [Fact]
        public void TryDecode_RoundTrips_Rfc8032_BasePoint()
        {
            var encoded = Convert.FromHexString(
                "5866666666666666666666666666666666666666666666666666666666666666");
            var roundTrip = new byte[32];

            Assert.True(Ed25519Point.TryDecode(encoded, out var point));
            point.Encode(roundTrip);

            Assert.Equal(encoded, roundTrip);
        }

        [Fact]
        public void TryDecode_Rejects_Noncanonical_And_Invalid_ZeroSign_Points()
        {
            var prime = Enumerable.Repeat(byte.MaxValue, 32).ToArray();
            prime[0] = 0xed;
            prime[31] = 0x7f;
            var invalidZeroSign = new byte[32];
            invalidZeroSign[0] = 1;
            invalidZeroSign[31] = 0x80;

            Assert.False(Ed25519Point.TryDecode(prime, out _));
            Assert.False(Ed25519Point.TryDecode(invalidZeroSign, out _));
            Assert.False(Ed25519Point.TryDecode(new byte[31], out _));
        }

        [Fact]
        public void GroupOperations_Preserve_Identity_And_Use_A_FixedScalarSchedule()
        {
            var encoded = Convert.FromHexString(
                "5866666666666666666666666666666666666666666666666666666666666666");
            var output = new byte[32];
            var scalar = new byte[32];
            scalar[0] = 1;

            Assert.True(Ed25519Point.TryDecode(encoded, out var basePoint));

            Ed25519Point.Add(basePoint, Ed25519Point.Identity).Encode(output);
            Assert.Equal(encoded, output);

            Ed25519Point.Multiply(basePoint, scalar).Encode(output);
            Assert.Equal(encoded, output);

            scalar[0] = 0;
            Ed25519Point.Multiply(basePoint, scalar).Encode(output);
            Assert.Equal(new byte[] { 1 }.Concat(new byte[31]).ToArray(), output);

            Ed25519Point.Double(basePoint).Encode(output);
            var doubled = output.ToArray();
            Ed25519Point.Add(basePoint, basePoint).Encode(output);
            Assert.Equal(doubled, output);
        }
    }

}
