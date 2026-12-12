namespace Neotales.KeePass.Tests
{

    public class KdbxChaCha20Tests
    {
        [Fact]
        public void Transform_keeps_its_position_across_protected_values()
        {
            var expected = "protected values must share one continuous stream"u8.ToArray();
            var split = expected.ToArray();

            using var singleStream = new KdbxChaCha20([1, 2, 3]);
            singleStream.Transform(expected);
            using var splitStream = new KdbxChaCha20([1, 2, 3]);
            splitStream.Transform(split.AsSpan(0, 17));
            splitStream.Transform(split.AsSpan(17));

            Assert.Equal(expected, split);
        }

        [Fact]
        public void Dispose_Is_Idempotent_And_Rejects_Further_Transforms()
        {
            var stream = new KdbxChaCha20([1, 2, 3]);

            stream.Dispose();
            stream.Dispose();

            Assert.Throws<ObjectDisposedException>(() => stream.Transform(new byte[1]));
        }
    }
}
