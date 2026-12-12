namespace Neotales.Age.Tests
{

    public sealed class AgeStreamingTests
    {
        private const int ChunkSize = 64 * 1024;

        [Fact]
        public void Encryptor_AcceptsPartialWrites_AndNonSeekableInput()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 37];
            Random.Shared.NextBytes(plaintext);
            using var source = new NonSeekableReadStream(plaintext);
            using var encrypted = new MemoryStream();
            using (var writer = AgeFile.CreateEncryptor(
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]))
            {
                writer.Write(plaintext.AsSpan(0, 1));
                writer.Write(plaintext.AsSpan(1, 1000));
                writer.Write(plaintext.AsSpan(1001));
            }

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(
                encrypted,
                output,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void EncryptReader_StreamsFromNonSeekableInput()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 11];
            Random.Shared.NextBytes(plaintext);
            using var source = new NonSeekableReadStream(plaintext);
            using var encrypted = new MemoryStream();
            using (var reader = AgeFile.EncryptReader(
                source,
                [AgeRecipient.FromPublicKey(key.PublicKey)]))
            {
                reader.CopyTo(encrypted);
            }

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(
                encrypted,
                output,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void DecryptReader_StreamsBinaryAndArmoredInput()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 9];
            Random.Shared.NextBytes(plaintext);
            using var source = new MemoryStream(plaintext);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                source,
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);

            encrypted.Position = 0;
            using (var reader = AgeFile.DecryptReader(
                encrypted,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]))
            using (var output = new MemoryStream())
            {
                reader.CopyTo(output);
                Assert.Equal(plaintext, output.ToArray());
            }

            using var armored = new MemoryStream();
            encrypted.Position = 0;
            AgeArmor.Encode(encrypted, armored);
            armored.Position = 0;
            using var armoredOutput = new MemoryStream();
            using (var reader = AgeFile.DecryptReader(
                armored,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]))
            {
                reader.CopyTo(armoredOutput);
            }

            Assert.Equal(plaintext, armoredOutput.ToArray());
        }

        [Fact]
        public void DecryptReaderAt_SupportsRandomAccess()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 123];
            Random.Shared.NextBytes(plaintext);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);

            var source = new MemoryStream(encrypted.ToArray());
            var originalPosition = source.Position;
            using var reader = AgeFile.DecryptReaderAt(
                source,
                source.Length,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(originalPosition, source.Position);
            Assert.True(reader.CanSeek);
            Assert.Equal(plaintext.Length, reader.Length);
            var first = new byte[100];
            Assert.Equal(first.Length, reader.ReadAt(first, 17));
            Assert.Equal(plaintext.AsSpan(17, first.Length).ToArray(), first);
            reader.Position = plaintext.Length - 10;
            var last = new byte[20];
            Assert.Equal(10, reader.Read(last, 0, last.Length));
            Assert.Equal(plaintext.AsSpan(plaintext.Length - 10).ToArray(), last.AsSpan(0, 10).ToArray());
        }

        [Fact]
        public void DecryptReaderAt_Failed_Chunk_Authentication_Drops_The_Cached_Chunk()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 37];
            Random.Shared.NextBytes(plaintext);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);

            var bytes = encrypted.ToArray();
            var header = AgeFile.ExtractHeader(new MemoryStream(bytes));
            var payloadOffset = header.Length + 16;

            // Corrupt a non-final chunk. The final chunk is the one the reader
            // authenticates at construction, so construction still succeeds.
            bytes[payloadOffset] ^= 0xFF;

            using var reader = AgeFile.DecryptReaderAt(
                new MemoryStream(bytes),
                bytes.Length,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            var destination = new byte[plaintext.Length];
            Assert.Throws<AgeException>(() => reader.ReadAt(destination, 0));

            var expectedLastChunk = plaintext.AsSpan(plaintext.Length - 37).ToArray();
            var lastChunk = new byte[37];
            Assert.Equal(37, reader.ReadAt(lastChunk, plaintext.Length - 37));
            Assert.Equal(expectedLastChunk, lastChunk);
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(65536)]
        [InlineData(65537)]
        public void DecryptReaderAt_AcceptsExactChunkSizes(int size)
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[size];
            Random.Shared.NextBytes(plaintext);
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);

            using var reader = AgeFile.DecryptReaderAt(
                new MemoryStream(encrypted.ToArray()),
                encrypted.Length,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);
            using var output = new MemoryStream();
            reader.CopyTo(output);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void DetachedHeader_RoundTripsWithInjectedFileKey()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = "detached header payload"u8.ToArray();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream(plaintext),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);

            var bytes = encrypted.ToArray();
            var header = AgeFile.ExtractHeader(new MemoryStream(bytes));
            var fileKey = AgeFile.DecryptHeader(
                header,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);
            var identity = AgeIdentity.FromFileKey(fileKey);
            using var output = new MemoryStream();
            AgeFile.Decrypt(new MemoryStream(bytes), output, [identity]);

            Assert.Equal(plaintext, output.ToArray());
        }

        [Fact]
        public void DetachedHeaderStream_Rejects_Empty_Identities()
        {
            var key = AgeKey.CreateX25519();
            using var encrypted = new MemoryStream();
            AgeFile.Encrypt(
                new MemoryStream("payload"u8.ToArray()),
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)]);
            var header = AgeFile.ExtractHeader(new MemoryStream(encrypted.ToArray()));

            var exception = Assert.Throws<ArgumentException>(() =>
                AgeFile.DecryptHeader(
                    new MemoryStream(header),
                    []));

            Assert.Equal("identities", exception.ParamName);
        }

        [Fact]
        public void Armor_StreamsRoundTrip()
        {
            var binary = new byte[(2 * ChunkSize) + 7];
            Random.Shared.NextBytes(binary);
            using var armored = new MemoryStream();
            AgeArmor.Encode(new MemoryStream(binary), armored);
            armored.Position = 0;
            using var decoded = new MemoryStream();
            AgeArmor.Decode(armored, decoded);

            Assert.Equal(binary, decoded.ToArray());
        }

        [Fact]
        public void StreamingReaderAndWriter_UseBoundedRequests()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(8 * ChunkSize) + 123];
            Random.Shared.NextBytes(plaintext);
            using var source = new BoundedReadStream(plaintext, ChunkSize + 1);
            using var sink = new BoundedWriteStream(128 * 1024);
            using (var reader = AgeFile.EncryptReader(
                source,
                [AgeRecipient.FromPublicKey(key.PublicKey)]))
            {
                reader.CopyTo(sink);
            }

            Assert.InRange(source.MaximumRequestedRead, 1, ChunkSize + 1);
            Assert.InRange(sink.MaximumRequestedWrite, 1, 128 * 1024);
        }

        [Fact]
        public void ArmoredEncryptor_StreamsRoundTrip()
        {
            var key = AgeKey.CreateX25519();
            var plaintext = new byte[(2 * ChunkSize) + 5];
            Random.Shared.NextBytes(plaintext);
            using var encrypted = new MemoryStream();
            using (var writer = AgeFile.CreateEncryptor(
                encrypted,
                [AgeRecipient.FromPublicKey(key.PublicKey)],
                armored: true))
            {
                writer.Write(plaintext);
            }

            encrypted.Position = 0;
            using var output = new MemoryStream();
            AgeFile.Decrypt(
                encrypted,
                output,
                [AgeIdentity.FromPrivateKey(key.PrivateKey)]);

            Assert.Equal(plaintext, output.ToArray());
        }

        private sealed class NonSeekableReadStream : Stream
        {
            private readonly MemoryStream inner;

            internal NonSeekableReadStream(byte[] data)
            {
                this.inner = new MemoryStream(data, writable: false);
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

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
                return this.inner.Read(buffer, offset, count);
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
                throw new NotSupportedException();
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    this.inner.Dispose();
                }

                base.Dispose(disposing);
            }
        }

        private sealed class BoundedReadStream : Stream
        {
            private readonly MemoryStream inner;
            private readonly int maximumRead;

            public BoundedReadStream(byte[] data, int maximumRead)
            {
                this.inner = new MemoryStream(data, writable: false);
                this.maximumRead = maximumRead;
            }

            public int MaximumRequestedRead
            {
                get; private set;
            }

            public override bool CanRead => true;

            public override bool CanSeek => false;

            public override bool CanWrite => false;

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
                this.MaximumRequestedRead = Math.Max(
                    this.MaximumRequestedRead,
                    count);
                return this.inner.Read(
                    buffer,
                    offset,
                    Math.Min(count, this.maximumRead));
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
                throw new NotSupportedException();
            }
        }

        /// <summary>
        /// A sink that records the largest write it was handed and refuses one larger
        /// than the bound it was given, so a test asserting a chunk size is a real
        /// bound rather than a recorded observation that could have been anything.
        /// </summary>
        private sealed class BoundedWriteStream : Stream
        {
            private readonly int maximumWrite;

            public BoundedWriteStream(int maximumWrite)
            {
                this.maximumWrite = maximumWrite;
            }

            public int MaximumRequestedWrite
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
                if (count > this.maximumWrite)
                {
                    throw new InvalidOperationException(
                        $"A write of {count} bytes exceeded the {this.maximumWrite} byte bound.");
                }

                this.MaximumRequestedWrite = Math.Max(
                    this.MaximumRequestedWrite,
                    count);
            }
        }
    }
}
