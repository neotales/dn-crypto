using System.Text;

namespace Neotales.KeePass.Tests
{

    public sealed class KdbxZeroizationTests
    {
        [Fact]
        public async Task Save_zeroizes_sensitive_buffers_on_success_and_failure()
        {
            var successBuffers = new List<byte[]>();
            await using (var destination = new MemoryStream())
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            using (var database = new KeePassDatabase())
            {
                database.AddEntry("Entry").Set(
                    "Secret",
                    ProtectedValue.FromText("secret", true));
                await KdbxFile.SaveAsync(
                    database,
                    destination,
                    "password".AsMemory(),
                    1,
                    TestContext.Current.CancellationToken);
            }

            AssertZeroed(successBuffers);

            var failureBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(failureBuffers.Add))
            using (var database = new KeePassDatabase())
            using (var destination = new ThrowOnWriteStream())
            {
                await Assert.ThrowsAsync<IOException>(
                    () => KdbxFile.SaveAsync(
                        database,
                        destination,
                        "password".AsMemory(),
                        1,
                        TestContext.Current.CancellationToken));
            }

            AssertZeroed(failureBuffers);
        }

        [Fact]
        public async Task Load_zeroizes_sensitive_buffers_on_success_and_bad_header_hash()
        {
            await using var source = new MemoryStream();
            using (var database = new KeePassDatabase())
            {
                database.AddEntry("Entry").Set(
                    "Secret",
                    ProtectedValue.FromText("secret", true));
                await KdbxFile.SaveAsync(
                    database,
                    source,
                    "password".AsMemory(),
                    1,
                    TestContext.Current.CancellationToken);
            }

            var successBuffers = new List<byte[]>();
            source.Position = 0;
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            {
                using var loaded = await KdbxFile.LoadAsync(
                    source,
                    "password".AsMemory(),
                    TestContext.Current.CancellationToken);
            }

            AssertZeroed(successBuffers);

            var bytes = source.ToArray();
            KdbxOuterHeader.Read(bytes, KdbxReadOptions.Default, out var headerLength);
            bytes[headerLength] ^= 0xFF;
            var failureBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(failureBuffers.Add))
            using (var corrupted = new MemoryStream(bytes))
            {
                await Assert.ThrowsAsync<System.Security.Cryptography.CryptographicException>(
                    () => KdbxFile.LoadAsync(
                        corrupted,
                        "password".AsMemory(),
                        TestContext.Current.CancellationToken));
            }

            Assert.NotEmpty(failureBuffers);
            AssertZeroed(failureBuffers);
        }

        [Fact]
        public async Task Legacy_hmac_buffers_are_zeroed_after_write_success_and_failure()
        {
            var baseKey = Enumerable.Repeat((byte)0x5a, 32).ToArray();
            var block = "payload"u8.ToArray();
            var successBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            using (var destination = new MemoryStream())
            {
                await KdbxFile.WriteBlockForTestingAsync(
                    destination,
                    0,
                    block,
                    baseKey,
                    TestContext.Current.CancellationToken);
            }

            AssertZeroed(successBuffers);

            var failureBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(failureBuffers.Add))
            using (var destination = new ThrowOnWriteStream())
            {
                await Assert.ThrowsAsync<IOException>(
                    () => KdbxFile.WriteBlockForTestingAsync(
                        destination,
                        0,
                        block,
                        baseKey,
                        TestContext.Current.CancellationToken));
            }

            AssertZeroed(failureBuffers);
        }

        [Fact]
        public void Legacy_read_buffers_are_zeroed_after_hmac_success_and_mismatch()
        {
            var baseKey = Enumerable.Repeat((byte)0x3c, 32).ToArray();
            var payload = "payload"u8.ToArray();
            var encoded = KdbxHmacBlocks.Write(payload, baseKey, 1024);
            var successBuffers = new List<byte[]>();
            System.Security.Cryptography.CryptographicException? failure = null;
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            {
                var actual = KdbxFile.ReadBlocksForTesting(
                    encoded,
                    baseKey,
                    KdbxReadOptions.Default);
                Assert.Equal(payload, actual);
            }

            AssertZeroed(successBuffers);

            var corrupted = encoded.ToArray();
            corrupted[0] ^= 0xFF;
            var failureBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(failureBuffers.Add))
            {
                failure = Assert.Throws<System.Security.Cryptography.CryptographicException>(
                    () => KdbxFile.ReadBlocksForTesting(
                        corrupted,
                        baseKey,
                        KdbxReadOptions.Default));
            }

            Assert.NotNull(failure);
            AssertZeroed(failureBuffers);
        }

        [Fact]
        public async Task Text_xml_and_hex_temporary_keys_are_zeroed()
        {
            var textBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(textBuffers.Add))
            using (var value = ProtectedValue.FromText("temporary plaintext", true))
            {
                Assert.Equal("temporary plaintext", value.RevealText());
            }

            Assert.NotEmpty(textBuffers);
            AssertZeroed(textBuffers);

            var key = Convert.ToBase64String(Enumerable.Repeat((byte)0x42, 32).ToArray());
            var successBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(successBuffers.Add))
            using (var credential = KdbxKeyFileCredential.FromXml(
                       Encoding.UTF8.GetBytes(CreateKeyFileXml(key))))
            {
                var component = await credential.GetKeyComponentAsync(
                    TestContext.Current.CancellationToken);
                Assert.Equal(32, component.Length);
            }

            Assert.NotEmpty(successBuffers);
            AssertZeroed(successBuffers);

            var failureBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(failureBuffers.Add))
            {
                Assert.Throws<KdbxFormatException>(
                    () => KdbxKeyFileCredential.FromXml(
                        Encoding.UTF8.GetBytes(CreateKeyFileXml(Convert.ToBase64String(new byte[31])))));
            }

            Assert.NotEmpty(failureBuffers);
            AssertZeroed(failureBuffers);

            var hexBuffers = new List<byte[]>();
            using (KdbxMemoryTestHooks.Observe(hexBuffers.Add))
            using (var credential = KdbxKeyFileCredential.FromBytes(
                       Encoding.ASCII.GetBytes(Convert.ToHexString(new byte[32]))))
            {
                var component = await credential.GetKeyComponentAsync(
                    TestContext.Current.CancellationToken);
                Assert.Equal(32, component.Length);
            }

            Assert.NotEmpty(hexBuffers);
            AssertZeroed(hexBuffers);
        }

        private static string CreateKeyFileXml(string key)
        {
            return $"<KeyFile><Meta><Version>1.00</Version></Meta><Key><Data>{key}</Data></Key></KeyFile>";
        }

        private static void AssertZeroed(IEnumerable<byte[]> buffers)
        {
            foreach (var buffer in buffers)
            {
                Assert.True(
                    buffer.All(value => value == 0),
                    "A sensitive test buffer still contains readable bytes.");
            }
        }

        private sealed class ThrowOnWriteStream : Stream
        {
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
                throw new IOException("The test destination rejected the write.");
            }

            public override ValueTask WriteAsync(
                ReadOnlyMemory<byte> buffer,
                CancellationToken cancellationToken = default)
            {
                throw new IOException("The test destination rejected the write.");
            }
        }
    }
}
