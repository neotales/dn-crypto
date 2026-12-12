using System.Buffers.Binary;

namespace Neotales.KeePass.Tests
{

    public class KdbxPrimitivesTests
    {
        [Fact]
        public void Uuid_preserves_the_exact_wire_bytes()
        {
            byte[] bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
            var uuid = KdbxUuid.FromBytes(bytes);
            Span<byte> written = stackalloc byte[16];

            Assert.True(uuid.TryWriteBytes(written));
            Assert.Equal(bytes, written.ToArray());
            Assert.Equal("AQIDBAUGBwgJCgsMDQ4PEA==", uuid.ToBase64String());
            Assert.Equal(uuid, KdbxUuid.ParseBase64(uuid.ToBase64String()));
        }

        [Fact]
        public void Timestamp_uses_little_endian_seconds_since_year_one()
        {
            Span<byte> bytes = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(bytes, 1);

            var timestamp = KdbxTimestamp.FromBytes(bytes);
            Assert.Equal(DateTimeOffset.MinValue.AddSeconds(1), timestamp);

            KdbxTimestamp.WriteBytes(timestamp, bytes);
            Assert.Equal(1, BinaryPrimitives.ReadInt64LittleEndian(bytes));
        }

        [Fact]
        public void Color_boolean_and_tags_have_deterministic_wire_forms()
        {
            Assert.Equal("#A0B1C2", KdbxColor.Parse("#a0b1c2").ToString());
            Assert.Equal(KdbxColor.Empty, KdbxColor.Parse(string.Empty));
            Assert.Null(KdbxBoolean.ParseNullable("null"));
            Assert.Equal("False", KdbxBoolean.FormatNullable(false));
            Assert.Equal(["one", "two"], KdbxTags.Parse("one;two"));
            Assert.Equal("one;two", KdbxTags.Format(["one", "two"]));
        }

        [Fact]
        public void Wire_primitives_reject_invalid_values()
        {
            Assert.Throws<ArgumentException>(() => KdbxUuid.FromBytes([1]));
            Assert.Throws<FormatException>(() => KdbxUuid.ParseBase64("not-a-uuid"));
            Assert.Throws<FormatException>(() => KdbxColor.Parse("blue"));
            Assert.Throws<FormatException>(() => KdbxBoolean.ParseNullable("true"));
            Assert.Throws<ArgumentException>(() => KdbxTags.Format(["contains;separator"]));
        }
    }
}
