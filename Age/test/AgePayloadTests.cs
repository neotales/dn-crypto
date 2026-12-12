namespace Neotales.Age.Tests
{

    public sealed class AgePayloadTests
    {
        private const int ChunkSize = 64 * 1024;
        private const long LargePayloadSize = (64L * 1024 * 1024) + 123;

        [Fact]
        public void Decrypt_DefaultPolicy_AllowsPayloadLargerThanLegacyLimit()
        {
            var key = AgeKey.CreateX25519();
            var directory = CreateTempDirectory();
            try
            {
                var plaintextPath = Path.Combine(directory, "plain.bin");
                var encryptedPath = Path.Combine(directory, "plain.bin.age");
                using (var plaintext = File.Create(plaintextPath))
                {
                    plaintext.SetLength(LargePayloadSize);
                }

                AgeFile.EncryptFile(
                    plaintextPath,
                    encryptedPath,
                    [AgeRecipient.FromPublicKey(key.PublicKey)]);

                var identity = AgeIdentity.FromPrivateKey(key.PrivateKey);
                using (var input = File.OpenRead(encryptedPath))
                using (var output = new CountingWriteStream())
                {
                    AgeFile.Decrypt(input, output, [identity]);

                    Assert.Equal(LargePayloadSize, output.BytesWritten);
                    Assert.InRange(output.LargestWrite, 1, ChunkSize);
                }

                using (var input = File.OpenRead(encryptedPath))
                using (var output = new CountingWriteStream())
                {
                    var exception = Assert.Throws<AgeException>(() => AgeFile.Decrypt(
                        input,
                        output,
                        [identity],
                        new AgeReadOptions { MaxPayloadBytes = 1024 }));

                    Assert.Equal(0, output.BytesWritten);
                    Assert.Equal("The age payload exceeds the configured limit.", exception.Message);
                }

                using (var input = File.OpenRead(encryptedPath))
                using (var output = new CountingWriteStream())
                {
                    AgeFile.Decrypt(
                        input,
                        output,
                        [identity],
                        new AgeReadOptions { MaxPayloadBytes = 128 * 1024 * 1024 });

                    Assert.Equal(LargePayloadSize, output.BytesWritten);
                    Assert.InRange(output.LargestWrite, 1, ChunkSize);
                }
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        private static string CreateTempDirectory()
        {
            return Directory.CreateDirectory(
                Path.Combine(Path.GetTempPath(), "neotales-age-payload-" + Guid.NewGuid().ToString("N"))).FullName;
        }

        private sealed class CountingWriteStream : Stream
        {
            public long BytesWritten
            {
                get; private set;
            }

            public int LargestWrite
            {
                get; private set;
            }

            public override bool CanRead => false;

            public override bool CanSeek => false;

            public override bool CanWrite => true;

            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override void Flush()
            {
            }

            public override int Read(byte[] buffer, int offset, int count)
            {
                throw new NotSupportedException();
            }

            public override long Seek(long offset, SeekOrigin origin)
            {
                throw new NotSupportedException();
            }

            public override void SetLength(long value)
            {
                throw new NotSupportedException();
            }

            public override void Write(byte[] buffer, int offset, int count)
            {
                this.RecordWrite(count);
            }

            public override void Write(ReadOnlySpan<byte> buffer)
            {
                this.RecordWrite(buffer.Length);
            }

            private void RecordWrite(int count)
            {
                this.BytesWritten += count;
                this.LargestWrite = Math.Max(this.LargestWrite, count);
            }
        }
    }
}
