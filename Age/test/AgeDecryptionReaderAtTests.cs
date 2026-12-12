namespace Neotales.Age.Tests
{

    public sealed class AgeDecryptionReaderAtTests
    {
        [Fact]
        public void A_failed_payload_authentication_clears_the_recovered_file_key()
        {
            var payloadOffset = AgeStreamCipher.NonceSize;
            var payloadSize = AgeStreamCipher.EncryptedChunkSize;
            using var source = new MemoryStream(new byte[payloadOffset + payloadSize]);
            var fileKey = new byte[16];
            for (var index = 0; index < fileKey.Length; index++)
                fileKey[index] = (byte)(index + 1);

            Assert.Throws<AgeException>(() => new AgeDecryptionReaderAt(
                source,
                payloadOffset,
                payloadSize,
                fileKey,
                AgeReadOptions.Default));

            Assert.All(fileKey, value => Assert.Equal(0, value));
        }
    }

}
