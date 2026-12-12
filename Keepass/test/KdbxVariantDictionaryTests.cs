namespace Neotales.KeePass.Tests
{

    public class KdbxVariantDictionaryTests
    {
        [Fact]
        public void Dictionary_round_trips_standard_and_unknown_values()
        {
            var dictionary = new KdbxVariantDictionary
            {
                ["R"] = new KdbxVariantValue(0x05, [1, 0, 0, 0, 0, 0, 0, 0]),
                ["$UUID"] = new KdbxVariantValue(0x42, [1, 2, 3]),
                ["Future"] = new KdbxVariantValue(0xFF, [4, 5]),
            };

            var decoded = KdbxVariantDictionary.Read(dictionary.Write(), KdbxReadOptions.Default);

            Assert.Equal(dictionary.Keys, decoded.Keys);
            foreach (var entry in dictionary)
            {
                Assert.Equal(entry.Value.Type, decoded[entry.Key].Type);
                Assert.Equal(entry.Value.Data, decoded[entry.Key].Data);
            }
        }

        [Fact]
        public void Dictionary_requires_a_terminator()
        {
            Assert.Throws<KdbxFormatException>(() => KdbxVariantDictionary.Read([0, 1], KdbxReadOptions.Default));
        }
    }
}
