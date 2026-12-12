using System.Buffers.Binary;

namespace Neotales.KeePass.Tests
{

    public class KdbxOuterHeaderTests
    {
        [Fact]
        public void Header_reads_required_fields_and_public_custom_data()
        {
            var data = CreateHeader((2, [1]), (3, [1, 0, 0, 0]), (4, [2]), (7, [3]), (11, [4]), (12, [5]));

            var header = KdbxOuterHeader.Read(data, KdbxReadOptions.Default, out var consumed);

            Assert.Equal(data.Length, consumed);
            Assert.Equal([5], header.PublicCustomData);
            Assert.Equal(data, header.RawBytes);
        }

        [Fact]
        public void Header_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            var source = CreateHeader((2, [1]), (3, [1, 0, 0, 0]), (4, [2]), (7, [3]), (11, [4]));
            var random = new Random(341);

            for (var iteration = 0; iteration < 128; iteration++)
            {
                var mutated = source.ToArray();
                mutated[random.Next(mutated.Length)] ^= (byte)(1 + random.Next(255));

                try
                {
                    _ = KdbxOuterHeader.Read(mutated, KdbxReadOptions.Default, out _);
                }
                catch (KdbxFormatException)
                {
                }
                catch (ArgumentException)
                {
                }
            }
        }

        [Fact]
        public void Header_reads_kdbx3_uint16_fields()
        {
            using var stream = new MemoryStream();
            var word = new byte[4];
            foreach (var number in new uint[] { 0x9AA2D903, 0xB54BFB67, 0x00030001 })
            {
                BinaryPrimitives.WriteUInt32LittleEndian(word, number);
                stream.Write(word);
            }

            void Field(byte id, byte[] payload)
            {
                stream.WriteByte(id);
                var length = new byte[2];
                BinaryPrimitives.WriteUInt16LittleEndian(length, (ushort)payload.Length);
                stream.Write(length);
                stream.Write(payload);
            }

            Field(2, [1]);
            Field(3, [1, 0, 0, 0]);
            Field(4, [2]);
            Field(5, new byte[32]);
            Field(6, [10, 0, 0, 0, 0, 0, 0, 0]);
            Field(7, [3]);
            Field(8, [4]);
            Field(9, new byte[32]);
            Field(10, [2, 0, 0, 0]);
            stream.WriteByte(0);
            stream.Write(new byte[2]);

            var header = KdbxOuterHeader.Read(stream.ToArray(), KdbxReadOptions.Default, out _);

            Assert.True(header.IsHashedBlockFormat);
            Assert.Equal(10ul, header.TransformRounds);
            Assert.Equal(2u, header.InnerRandomStreamId);
        }

        [Fact]
        public void Header_rejects_duplicate_fields()
        {
            var data = CreateHeader((2, [1]), (2, [1]), (3, [1, 0, 0, 0]), (4, [2]), (7, [3]), (11, [4]));

            Assert.Throws<KdbxFormatException>(() => KdbxOuterHeader.Read(data, KdbxReadOptions.Default, out _));
        }

        private static byte[] CreateHeader(params (byte id, byte[] value)[] fields)
        {
            using var stream = new MemoryStream();
            Span<byte> value = stackalloc byte[4];
            foreach (var number in new uint[] { 0x9AA2D903, 0xB54BFB67, 0x00040001 })
            {
                BinaryPrimitives.WriteUInt32LittleEndian(value, number);
                stream.Write(value);
            }

            foreach (var field in fields)
            {
                stream.WriteByte(field.id);
                BinaryPrimitives.WriteInt32LittleEndian(value, field.value.Length);
                stream.Write(value);
                stream.Write(field.value);
            }

            stream.WriteByte(0);
            BinaryPrimitives.WriteInt32LittleEndian(value, 4);
            stream.Write(value);
            stream.Write([13, 10, 13, 10]);
            return stream.ToArray();
        }
    }
}
