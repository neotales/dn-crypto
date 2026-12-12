namespace Neotales.Crypto.Tests
{

    /// <summary>
    /// Applies a deterministic, size-capped mutation corpus to a parser.
    /// </summary>
    /// <remarks>
    /// This is a regression harness, not a claim of complete fuzz coverage.
    /// Each parser keeps its own seed so failures can be replayed exactly.
    /// </remarks>
    internal static class BoundedParserCorpus
    {
        public const int DefaultMutationCount = 256;

        public const int MaximumInputLength = 16 * 1024;

        public static void MutateText(string source, int seed, Action<string> parse)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(parse);
            Assert.InRange(source.Length, 1, MaximumInputLength);

            var random = new Random(seed);

            for (var iteration = 0; iteration < DefaultMutationCount; iteration++)
            {
                parse(MutateCharacters(source, random));
            }
        }

        public static void MutateBytes(ReadOnlySpan<byte> source, int seed, Action<byte[]> parse)
        {
            ArgumentNullException.ThrowIfNull(parse);
            Assert.InRange(source.Length, 1, MaximumInputLength);

            var random = new Random(seed);

            for (var iteration = 0; iteration < DefaultMutationCount; iteration++)
            {
                parse(MutateBytes(source, random));
            }
        }

        private static string MutateCharacters(string source, Random random)
        {
            var mutated = source.ToCharArray();
            var changes = 1 + random.Next(8);

            for (var change = 0; change < changes; change++)
            {
                var index = random.Next(mutated.Length);
                mutated[index] = (char)random.Next(0x20, 0x7F);
            }

            return new string(mutated);
        }

        private static byte[] MutateBytes(ReadOnlySpan<byte> source, Random random)
        {
            var mutated = source.ToArray();
            var changes = 1 + random.Next(8);

            for (var change = 0; change < changes; change++)
            {
                var index = random.Next(mutated.Length);
                mutated[index] ^= (byte)(1 + random.Next(255));
            }

            return mutated;
        }
    }

}
