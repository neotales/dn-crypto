namespace Neotales.Crypto.Tests
{

    public class CryptographicSizeTests
    {
        [Fact]
        public void Add_Returns_The_Checked_Sum()
        {
            var result = CryptographicSize.Add(12, 30, "size");

            Assert.Equal(42, result);
        }

        [Fact]
        public void Add_Rejects_Overflow()
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => CryptographicSize.Add(int.MaxValue, 1, "size"));
        }

        [Fact]
        public void Multiply_Returns_The_Checked_Product()
        {
            var result = CryptographicSize.Multiply(6, 7, "size");

            Assert.Equal(42, result);
        }

        [Fact]
        public void Multiply_Rejects_Overflow()
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => CryptographicSize.Multiply(int.MaxValue, 2, "size"));
        }

        [Theory]
        [InlineData(-1)]
        [InlineData(int.MinValue)]
        public void ValidateNonNegative_Rejects_Negative_Values(int value)
        {
            Assert.Throws<ArgumentOutOfRangeException>(
                () => CryptographicSize.ValidateNonNegative(value, "size"));
        }
    }

}
