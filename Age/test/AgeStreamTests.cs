using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgeStreamTests
    {
        private const int ChunkSize = 64 * 1024;
        private const int TagSize = 16;

        [Theory]
        [InlineData(0)]
        [InlineData(65535)]
        [InlineData(65536)]
        [InlineData(65537)]
        [InlineData(131072)]
        public void Encrypt_Decrypt_RoundTrips_Exact_Stream_Sizes(int size)
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[size];
            Random.Shared.NextBytes(plaintext);
            var encrypted = Encrypt(plaintext, AgeRecipient.FromPublicKey(key.PublicKey));
            var chunkCount = size == 0 ? 1 : ((size + ChunkSize - 1) / ChunkSize);
            var payloadLength = encrypted.Length - FindPayloadOffset(encrypted);
            using var input = new MemoryStream(encrypted);
            using var output = new MemoryStream();

            AgeFile.Decrypt(input, output, [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(16 + size + (chunkCount * TagSize), payloadLength);
            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void Decrypt_Rejects_Empty_Final_Chunk_After_Prior_Chunk()
        {
            var key = AgeKey.CreateX25519();
            var recipient = new RecordingRecipient(AgeRecipient.FromPublicKey(key.PublicKey));
            var plaintext = new byte[ChunkSize + 1];
            Random.Shared.NextBytes(plaintext);
            var encrypted = Encrypt(plaintext, recipient);
            var payloadOffset = FindPayloadOffset(encrypted);
            var firstChunkEnd = payloadOffset + 16 + ChunkSize + TagSize;
            var emptyFinal = CreateChunk(
                recipient.FileKey,
                encrypted.AsSpan(payloadOffset, 16).ToArray(),
                1,
                isFinal: true,
                []);
            var malformed = new byte[firstChunkEnd + emptyFinal.Length];
            encrypted.AsSpan(0, firstChunkEnd).CopyTo(malformed);
            emptyFinal.CopyTo(malformed, firstChunkEnd);

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                new MemoryStream(malformed),
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(ChunkSize)]
        public void Decrypt_Rejects_Trailing_Bytes_After_Final_Chunk(int size)
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[size];
            Random.Shared.NextBytes(plaintext);
            var encrypted = Encrypt(plaintext, AgeRecipient.FromPublicKey(key.PublicKey));
            var withTrailing = new byte[encrypted.Length + 1];
            encrypted.CopyTo(withTrailing, 0);
            withTrailing[^1] = 0x2a;

            Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                new MemoryStream(withTrailing),
                new MemoryStream(),
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]));
        }

        private static byte[] Encrypt(byte[] plaintext, AgeRecipient recipient)
        {
            using var input = new MemoryStream(plaintext);
            using var output = new MemoryStream();
            AgeFile.Encrypt(input, output, [recipient]);
            return output.ToArray();
        }

        private static int FindPayloadOffset(byte[] encrypted)
        {
            var text = Encoding.ASCII.GetString(encrypted);
            var headerStart = text.IndexOf("\n--- ", StringComparison.Ordinal);
            if (headerStart < 0)
                throw new InvalidOperationException("The encrypted header marker is missing.");

            var headerEnd = text.IndexOf('\n', headerStart + 1);
            return headerEnd < 0 ? throw new InvalidOperationException("The encrypted header is truncated.") : headerEnd + 1;
        }

        private static byte[] CreateChunk(
            byte[] fileKey,
            byte[] payloadNonce,
            ulong counter,
            bool isFinal,
            byte[] plaintext)
        {
            var payloadKey = CryptoPrimitives.Hkdf(fileKey, payloadNonce, "payload");
            var chunkNonce = new byte[12];
            for (var i = 10; i >= 0; i--)
            {
                chunkNonce[i] = (byte)counter;
                counter >>= 8;
            }

            chunkNonce[11] = isFinal ? (byte)1 : (byte)0;
            var result = new byte[plaintext.Length + TagSize];
            try
            {
                using var aead = new ChaCha20Poly1305(payloadKey);
                aead.Encrypt(
                    chunkNonce,
                    plaintext,
                    result.AsSpan(0, plaintext.Length),
                    result.AsSpan(plaintext.Length));
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payloadKey);
                CryptographicOperations.ZeroMemory(chunkNonce);
            }
        }

        private sealed class RecordingRecipient : AgeRecipient
        {
            private readonly AgeRecipient inner;

            public RecordingRecipient(AgeRecipient inner)
            {
                this.inner = inner;
            }

            public byte[] FileKey { get; private set; } = [];

            public override string Kind => this.inner.Kind;

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                this.FileKey = [.. fileKey];
                return this.inner.Wrap(fileKey);
            }
        }
    }
}
