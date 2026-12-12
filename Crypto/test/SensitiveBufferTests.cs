namespace Neotales.Crypto.Tests
{

    public class SensitiveBufferTests
    {
        [Fact]
        public void Dispose_Is_Idempotent_And_Rejects_Further_Access()
        {
            var buffer = SensitiveBuffer.Rent(32);
            buffer.Span.Fill(0xA5);

            buffer.Dispose();
            buffer.Dispose();

            Assert.Throws<ObjectDisposedException>(() => _ = buffer.Span.ToArray());
        }

        [Fact]
        public void Rent_Rejects_An_Empty_Buffer()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => SensitiveBuffer.Rent(0));
        }
    }

}
