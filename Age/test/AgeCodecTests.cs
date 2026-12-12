namespace Neotales.Age.Tests
{

    public static class AgeCodecTests
    {
        [Fact]
        public static void AgeBase64_Encodes_Without_Padding_And_Decodes()
        {
            var bytes = new byte[] { 1, 2, 3, 4 };

            var encoded = AgeBase64.Encode(bytes);
            var decoded = AgeBase64.Decode(encoded);

            Assert.DoesNotContain('=', encoded);
            Assert.Equal(bytes, decoded);
        }

        [Fact]
        public static void AgeBase64_Rejects_Padded_Invalid_Length_And_NonCanonical_Values()
        {
            Assert.Throws<FormatException>(() => AgeBase64.Decode("AQ=="));
            Assert.Throws<FormatException>(() => AgeBase64.Decode("A"));
            Assert.Throws<FormatException>(() => AgeBase64.Decode("AB"));
        }

        [Fact]
        public static void Bech32_RoundTrips_And_Lowercases_Hrp()
        {
            var bytes = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();

            var encoded = Bech32.Encode("AGE", bytes);
            var (hrp, decoded) = Bech32.Decode(encoded.ToUpperInvariant());

            Assert.StartsWith("age1", encoded);
            Assert.Equal("age", hrp);
            Assert.Equal(bytes, decoded);
        }

        [Fact]
        public static void Bech32_Rejects_Invalid_Forms()
        {
            var encoded = Bech32.Encode("age", [1, 2, 3]);
            var tampered = encoded[..^1] + (encoded[^1] == 'q' ? 'p' : 'q');

            Assert.Throws<ArgumentNullException>(() => Bech32.Decode(null!));
            Assert.Throws<FormatException>(() => Bech32.Decode(string.Empty));
            Assert.Throws<FormatException>(() => Bech32.Decode("Age1mixedcase"));
            Assert.Throws<FormatException>(() => Bech32.Decode("age1invalid!"));
            Assert.Throws<FormatException>(() => Bech32.Decode(tampered));
        }

        [Fact]
        public static void Bech32_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            var encoded = Bech32.Encode("age", Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());
            var random = new Random(3447);

            Assert.InRange(encoded.Length, 1, 16 * 1024);

            for (var iteration = 0; iteration < 256; iteration++)
            {
                var mutated = encoded.ToCharArray();
                var changes = 1 + random.Next(8);
                for (var change = 0; change < changes; change++)
                {
                    mutated[random.Next(mutated.Length)] = (char)random.Next(0x20, 0x7F);
                }

                try
                {
                    _ = Bech32.Decode(new string(mutated));
                }
                catch (FormatException)
                {
                }
                catch (ArgumentException)
                {
                }
            }
        }

        [Fact]
        public static void AgeBase64_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            var encoded = AgeBase64.Encode([1, 2, 3, 4, 5]);
            var random = new Random(3448);

            for (var iteration = 0; iteration < 256; iteration++)
            {
                var mutated = encoded.ToCharArray();
                mutated[random.Next(mutated.Length)] = (char)random.Next(0x20, 0x7F);

                try
                {
                    _ = AgeBase64.Decode(new string(mutated));
                }
                catch (FormatException)
                {
                }
            }
        }
    }
}
