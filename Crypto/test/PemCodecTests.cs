using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class PemCodecTests
    {
        [Fact]
        public void Encode_And_Decode_Round_Trip_One_Pem_Block()
        {
            var der = Convert.FromHexString("3003020101");

            var pem = PemCodec.Encode("TEST DATA", der);
            var decoded = PemCodec.Decode(pem, "TEST DATA");

            Assert.Equal(der, decoded);
        }

        [Fact]
        public void DecodeDer_Requires_Exactly_One_Der_Value()
        {
            var pem = PemCodec.Encode("TEST DATA", Convert.FromHexString("3003020101"));

            Assert.Equal(Convert.FromHexString("3003020101"), PemCodec.DecodeDer(pem, "TEST DATA"));
            Assert.Throws<ArgumentException>(() => PemCodec.ValidateDer(
                Convert.FromHexString("300302010100")));
        }

        [Fact]
        public void Decode_Rejects_A_Mismatched_Label()
        {
            var pem = PemCodec.Encode("TEST DATA", [1, 2, 3]);

            Assert.Throws<ArgumentException>(() => PemCodec.Decode(pem, "OTHER DATA"));
        }

        [Fact]
        public void Decode_Rejects_Trailing_Text_And_A_Second_Block()
        {
            var pem = PemCodec.Encode("TEST DATA", [1, 2, 3]);

            Assert.Throws<ArgumentException>(() => PemCodec.Decode(pem + "text", "TEST DATA"));
            Assert.Throws<ArgumentException>(() => PemCodec.Decode(pem + pem, "TEST DATA"));
        }

        [Fact]
        public void Encode_Rejects_A_Der_Payload_Over_Its_Bound()
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => PemCodec.Encode("TEST DATA", new byte[PemCodec.MaximumDecodedLength + 1]));
        }

        [Fact]
        public void Decode_Rejects_A_Der_Payload_Over_Its_Bound()
        {
            var overLimit = new byte[PemCodec.MaximumDecodedLength + 1];
            var pem = new string(PemEncoding.Write("TEST DATA", overLimit));

            Assert.Throws<ArgumentOutOfRangeException>(() => PemCodec.Decode(pem, "TEST DATA"));
        }

        [Fact]
        public void DecodeDer_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            const int mutationCount = 512;
            const int maximumInputLength = 16 * 1024;
            var random = new Random(344);
            var der = new byte[131];
            der[0] = 0x04;
            der[1] = 0x81;
            der[2] = 0x80;
            random.NextBytes(der.AsSpan(3));
            var source = PemCodec.Encode("TEST DATA", der);

            Assert.InRange(source.Length, 1, maximumInputLength);

            for (var iteration = 0; iteration < mutationCount; iteration++)
            {
                var mutated = source.ToCharArray();
                var changes = 1 + random.Next(8);

                for (var change = 0; change < changes; change++)
                {
                    var index = random.Next(mutated.Length);
                    mutated[index] = (char)random.Next(0x20, 0x7F);
                }

                try
                {
                    _ = PemCodec.DecodeDer(new string(mutated), "TEST DATA");
                }
                catch (ArgumentException)
                {
                    // Malformed mutations must fail as ordinary input errors.
                }
            }
        }
    }

}
