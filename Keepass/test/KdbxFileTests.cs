using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace Neotales.KeePass.Tests
{

    public class KdbxFileTests
    {
        [Fact]
        public void Model_finds_nested_groups_and_entries()
        {
            var database = new KeePassDatabase();
            var group = database.AddGroup("Personal");
            var entry = group.AddEntry("Email");
            entry.UserName = "person@example.test";

            Assert.Same(group, database.FindGroup(group.Id));
            Assert.Same(entry, database.FindEntry(item => item.UserName == "person@example.test"));
        }

        [Fact]
        public void Model_finds_all_matching_items_and_walks_pre_order()
        {
            var database = new KeePassDatabase("Root");
            var first = database.AddGroup("Personal");
            first.AddEntry("First");
            var second = database.AddGroup("Personal");
            second.AddEntry("Second");
            var visited = new List<string>();

            Assert.Equal(["Personal", "Personal"], database.FindGroups(group => group.Name == "Personal").Select(group => group.Name));
            Assert.Equal(["First", "Second"], database.FindEntries(entry => true).Select(entry => entry.Title));

            database.Walk(group => visited.Add($"G:{group.Name}"), entry => visited.Add($"E:{entry.Title}"));

            Assert.Equal(["G:Root", "G:Personal", "E:First", "G:Personal", "E:Second"], visited);
        }

        [Fact]
        public void Model_merges_source_only_entries()
        {
            var target = new KeePassDatabase();
            var source = new KeePassDatabase();
            source.AddEntry("Imported");

            target.MergeFrom(source);

            Assert.NotNull(target.FindEntry(entry => entry.Title == "Imported"));
        }

        [Fact]
        public async Task Model_merge_replaces_complete_imported_state_and_preserves_source_placement()
        {
            var source = await ReadTreeAsync(SourceMergeXml);
            var target = await ReadTreeAsync(TargetMergeXml);
            var sourceGroup = Assert.Single(source.Root.Groups);
            var sourceEntry = Assert.Single(sourceGroup.Entries);
            var targetGroup = Assert.Single(target.Root.Groups, group => group.Id == sourceGroup.Id);
            var targetEntry = Assert.Single(target.Root.Groups.Single(group => group.Name == "Elsewhere").Entries);
            var time = DateTimeOffset.UnixEpoch.AddDays(2);

            source.Root.Name = "Source root";
            source.Root.Notes = "root notes";
            source.Root.Tags.Add("root-tag");
            source.Root.CustomData.Set("root", "data", time);
            source.Root.Times.LastModificationTime = time;
            sourceGroup.Name = "Imported group";
            sourceGroup.Notes = "group notes";
            sourceGroup.IconId = 7;
            sourceGroup.IsExpanded = false;
            sourceGroup.DefaultAutoTypeSequence = "{TITLE}";
            sourceGroup.EnableAutoType = false;
            sourceGroup.EnableSearching = true;
            sourceGroup.Tags.Add("group-tag");
            sourceGroup.CustomData.Set("group", "data", time);
            sourceGroup.Times.CreationTime = time;
            sourceGroup.Times.LastModificationTime = time;
            sourceEntry.Set("Custom", ProtectedValue.FromText("secret", true));
            sourceEntry.IconId = 9;
            sourceEntry.ForegroundColor = KdbxColor.Parse("#010203");
            sourceEntry.BackgroundColor = KdbxColor.Parse("#040506");
            sourceEntry.OverrideUrl = "https://override.test";
            sourceEntry.QualityCheck = false;
            sourceEntry.Tags.Add("entry-tag");
            sourceEntry.CustomData.Set("entry", "data", time);
            sourceEntry.Times.LastModificationTime = time;
            sourceEntry.Times.Expires = true;
            sourceEntry.Times.UsageCount = 3;
            sourceEntry.AutoType.Enabled = false;
            sourceEntry.AutoType.DataTransferObfuscation = 2;
            sourceEntry.AutoType.DefaultSequence = "{USERNAME}";
            sourceEntry.AutoType.AddAssociation("Browser", "{PASSWORD}");
            sourceEntry.AddAttachment("file.bin", source.BinaryPool.Add([1, 2, 3], true));
            var snapshot = sourceEntry.AddHistorySnapshot();
            snapshot.Set("Title", "Previous");
            snapshot.Times.LastModificationTime = time;
            snapshot.AutoType.DefaultSequence = "{TITLE}";
            targetEntry.Times.LastModificationTime = DateTimeOffset.UnixEpoch;

            target.MergeFrom(source, KeePassMergeStrategy.PreferSource);

            var merged = Assert.Single(targetGroup.Entries);
            Assert.Equal("Source root", target.Root.Name);
            Assert.Equal("root notes", target.Root.Notes);
            Assert.Equal("data", Assert.Single(target.Root.CustomData.Items).Value);
            Assert.Equal("Imported group", targetGroup.Name);
            Assert.Equal("group notes", targetGroup.Notes);
            Assert.Equal(7, targetGroup.IconId);
            Assert.False(targetGroup.IsExpanded);
            Assert.Equal("group-tag", Assert.Single(targetGroup.Tags));
            Assert.Equal("data", Assert.Single(targetGroup.CustomData.Items).Value);
            Assert.Same(merged, target.FindEntry(sourceEntry.Id));
            Assert.Equal("secret", merged.Get("Custom"));
            Assert.True(merged.Fields.Single(field => field.Key == "Custom").Value.IsProtected);
            Assert.Equal(9, merged.IconId);
            Assert.Equal(KdbxColor.Parse("#010203"), merged.ForegroundColor);
            Assert.Equal("https://override.test", merged.OverrideUrl);
            Assert.False(merged.QualityCheck);
            Assert.True(merged.Times.Expires);
            Assert.Equal(3UL, merged.Times.UsageCount);
            Assert.Equal("entry-tag", Assert.Single(merged.Tags));
            Assert.Equal("data", Assert.Single(merged.CustomData.Items).Value);
            Assert.False(merged.AutoType.Enabled);
            Assert.Equal(2, merged.AutoType.DataTransferObfuscation);
            Assert.Equal("Browser", Assert.Single(merged.AutoType.Associations).Window);
            Assert.Equal("Previous", Assert.Single(merged.History).Title);
            Assert.Equal("{TITLE}", merged.History[0].AutoType.DefaultSequence);
            Assert.Equal("file.bin", Assert.Single(merged.Attachments).Name);
            Assert.Same(target.BinaryPool.Records[0], merged.Attachments[0].Binary);
        }

        [Fact]
        public async Task Model_merge_strategies_keep_or_select_imported_conflicts()
        {
            var source = await ReadTreeAsync(SourceMergeXml);
            var target = await ReadTreeAsync(TargetMergeXml);
            var sourceEntry = Assert.Single(Assert.Single(source.Root.Groups).Entries);
            var targetEntry = Assert.Single(target.Root.Groups.Single(group => group.Name == "Elsewhere").Entries);

            sourceEntry.Title = "Source";
            sourceEntry.Times.LastModificationTime = DateTimeOffset.UnixEpoch;
            targetEntry.Title = "Target";
            targetEntry.Times.LastModificationTime = DateTimeOffset.UnixEpoch.AddDays(1);

            target.MergeFrom(source, KeePassMergeStrategy.KeepTarget);

            Assert.Equal("Target", targetEntry.Title);
            Assert.Same(targetEntry, target.Root.Groups.Single(group => group.Name == "Elsewhere").Entries.Single());

            target.MergeFrom(source, KeePassMergeStrategy.NewestModification);

            Assert.Equal("Target", targetEntry.Title);

            sourceEntry.Times.LastModificationTime = DateTimeOffset.UnixEpoch.AddDays(2);
            target.MergeFrom(source, KeePassMergeStrategy.NewestModification);

            Assert.Equal("Source", targetEntry.Title);
            Assert.Same(targetEntry, target.Root.Groups.Single(group => group.Name == "Source").Entries.Single());
        }

        [Fact]
        public async Task Save_and_load_round_trips_the_model()
        {
            var database = new KeePassDatabase();
            database.Meta.DatabaseName = "Vault";
            var entry = database.AddGroup("Personal").AddEntry("Email");
            entry.UserName = "person@example.test";
            entry.Password = "correct horse battery staple";
            entry.Url = "https://example.test";
            entry.Set("Note", "private");
            await using var stream = new MemoryStream();

            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;
            var loaded = await KdbxFile.LoadAsync(stream, "password".AsMemory(), TestContext.Current.CancellationToken);
            var loadedEntry = loaded.FindEntry(item => item.Title == "Email");

            Assert.NotNull(loadedEntry);
            Assert.Equal("correct horse battery staple", loadedEntry.Password);
            Assert.Equal("private", loadedEntry.Get("Note"));
        }

        [Theory]
        [InlineData(true, false, false)]
        [InlineData(false, true, false)]
        [InlineData(false, false, true)]
        [InlineData(true, true, false)]
        [InlineData(true, false, true)]
        [InlineData(false, true, true)]
        [InlineData(true, true, true)]
        public async Task Save_and_load_supports_every_credential_combination(bool includePassword, bool includeKeyFile, bool includeProvider)
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Password = "secret";
            await using var stream = new MemoryStream();

            using (var credentials = CreateCredentials(includePassword, includeKeyFile, includeProvider))
            {
                await KdbxFile.SaveAsync(database, stream, credentials, 10, TestContext.Current.CancellationToken);
            }

            stream.Position = 0;
            using var loadCredentials = CreateCredentials(includePassword, includeKeyFile, includeProvider);
            var loaded = await KdbxFile.LoadAsync(stream, loadCredentials, TestContext.Current.CancellationToken);

            Assert.Equal("secret", loaded.FindEntry(item => item.Title == "Entry")?.Password);
        }

        [Fact]
        public async Task Save_with_credentials_honors_cancellation_before_requesting_components()
        {
            var provider = new TrackingProvider();
            using var credentials = new KdbxCredentials(null, provider);
            await using var destination = new MemoryStream();
            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => KdbxFile.SaveAsync(new KeePassDatabase(), destination, credentials, 10, cancellation.Token));

            Assert.False(provider.WasRequested);
        }

        [Fact]
        public async Task Load_authenticates_and_decodes_a_partial_read_stream()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Password = "secret";
            await using var saved = new MemoryStream();
            await KdbxFile.SaveAsync(database, saved, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            await using var source = new PartialReadStream(saved.ToArray(), maximumReadSize: 3);

            var loaded = await KdbxFile.LoadAsync(source, "password".AsMemory(), TestContext.Current.CancellationToken);

            Assert.Equal("secret", loaded.FindEntry(item => item.Title == "Entry")?.Password);
        }

        [Fact]
        public async Task Load_rejects_wrong_password_and_tampering()
        {
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(new KeePassDatabase(), stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            var bytes = stream.ToArray();
            await using var wrongPassword = new MemoryStream(bytes);
            await Assert.ThrowsAsync<CryptographicException>(() => KdbxFile.LoadAsync(wrongPassword, "wrong".AsMemory(), TestContext.Current.CancellationToken));

            bytes[^36] ^= 1;
            await using var tampered = new MemoryStream(bytes);
            await Assert.ThrowsAsync<CryptographicException>(() => KdbxFile.LoadAsync(tampered, "password".AsMemory(), TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Load_rejects_data_after_the_terminal_hmac_block()
        {
            await using var saved = new MemoryStream();
            await KdbxFile.SaveAsync(new KeePassDatabase(), saved, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            var bytes = saved.ToArray().Append((byte)0).ToArray();
            await using var input = new MemoryStream(bytes);

            await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.LoadAsync(input, "password".AsMemory(), TestContext.Current.CancellationToken));
        }

        [Fact]
        public async Task Hmac_block_stream_round_trips_multiple_blocks()
        {
            var input = RandomNumberGenerator.GetBytes(17);
            var baseKey = RandomNumberGenerator.GetBytes(64);
            await using var encoded = new MemoryStream();
            await using var decoded = new MemoryStream();
            await using var source = new MemoryStream(input, writable: false);

            await KdbxHmacBlocks.WriteAsync(encoded, source, baseKey, 4, TestContext.Current.CancellationToken);
            encoded.Position = 0;
            await KdbxHmacBlocks.ReadAsync(
                encoded,
                decoded,
                baseKey,
                new KdbxReadOptions { MaxBlockBytes = 4 },
                TestContext.Current.CancellationToken);

            Assert.Equal(input, decoded.ToArray());
        }

        [Fact]
        public async Task Hmac_block_stream_round_trips_randomized_payloads()
        {
            var random = new Random(824_593);
            var baseKey = new byte[64];
            random.NextBytes(baseKey);

            for (var iteration = 0; iteration < 64; iteration++)
            {
                var input = new byte[random.Next(0, 2049)];
                random.NextBytes(input);
                var blockSize = random.Next(1, 258);
                await using var encoded = new MemoryStream();
                await using var decoded = new MemoryStream();
                await using var source = new PartialReadStream(input, maximumReadSize: random.Next(1, blockSize + 1));

                await KdbxHmacBlocks.WriteAsync(encoded, source, baseKey, blockSize, TestContext.Current.CancellationToken);
                encoded.Position = 0;
                await KdbxHmacBlocks.ReadAsync(
                    encoded,
                    decoded,
                    baseKey,
                    new KdbxReadOptions { MaxBlockBytes = blockSize },
                    TestContext.Current.CancellationToken);

                Assert.Equal(input, decoded.ToArray());
            }
        }

        [Fact]
        public async Task Hmac_block_stream_coalesces_partial_source_reads()
        {
            var input = RandomNumberGenerator.GetBytes(17);
            var baseKey = RandomNumberGenerator.GetBytes(64);
            await using var encoded = new MemoryStream();
            await using var source = new PartialReadStream(input, maximumReadSize: 1);

            await KdbxHmacBlocks.WriteAsync(encoded, source, baseKey, 4, TestContext.Current.CancellationToken);

            Assert.Equal(17 + (36 * 6), encoded.Length);
        }

        [Fact]
        public async Task Hmac_block_stream_honors_cancellation()
        {
            var input = RandomNumberGenerator.GetBytes(17);
            var baseKey = RandomNumberGenerator.GetBytes(64);
            await using var encoded = new MemoryStream();
            await using var source = new MemoryStream(input, writable: false);
            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => KdbxHmacBlocks.WriteAsync(encoded, source, baseKey, 4, cancellation.Token));
        }

        [Fact]
        public async Task Load_rejects_input_that_exceeds_the_configured_limit()
        {
            await using var stream = new MemoryStream(new byte[128]);
            var options = new KdbxReadOptions { MaxInputBytes = 68 };

            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.LoadAsync(stream, "password".AsMemory(), options, TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_rejects_blocks_that_exceed_the_configured_limit()
        {
            await using var saved = new MemoryStream();
            await KdbxFile.SaveAsync(
                new KeePassDatabase(),
                saved,
                "password".AsMemory(),
                10,
                TestContext.Current.CancellationToken);
            saved.Position = 0;
            var options = new KdbxReadOptions { MaxBlockBytes = 1 };

            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.LoadAsync(saved, "password".AsMemory(), options, TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Load_rejects_compressed_payloads_that_exceed_the_configured_limit()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Set("Notes", new string('a', 2048));
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;

            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.LoadAsync(
                    stream,
                    "password".AsMemory(),
                    new KdbxReadOptions { MaxDecompressedBytes = 100 },
                    TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.ResourceLimit, exception.Kind);
        }

        [Fact]
        public async Task Save_and_load_preserves_protected_values_history_and_attachments()
        {
            var database = new KeePassDatabase();
            database.BinaryPool.Add("attachment"u8, isProtected: true);
            var entry = database.AddEntry("Entry");
            entry.Set("Secret", ProtectedValue.FromText("value", isProtected: true));
            entry.AddAttachmentReference("file.txt", 0);
            entry.AddHistorySnapshot().Set("Secret", ProtectedValue.FromText("old", isProtected: true));
            database.Meta.DatabaseName = "Vault";
            await using var stream = new MemoryStream();

            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;
            var loaded = await KdbxFile.LoadAsync(stream, "password".AsMemory(), TestContext.Current.CancellationToken);
            var loadedEntry = loaded.FindEntry(item => item.Title == "Entry");

            Assert.NotNull(loadedEntry);
            Assert.Equal("value", loadedEntry.Get("Secret"));
            Assert.Single(loadedEntry.History);
            Assert.Equal("old", loadedEntry.History[0].Get("Secret"));
            Assert.Same(loaded.BinaryPool.Records[0], loadedEntry.Attachments[0].Binary);
            Assert.Equal("Vault", loaded.Meta.DatabaseName);
        }

        [Fact]
        public async Task Save_and_load_supports_chacha20_without_compression()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Password = "secret";
            await using var stream = new MemoryStream();
            var options = new KdbxWriteOptions
            {
                Cipher = KdbxOuterCipher.ChaCha20,
                Compression = KdbxCompression.None,
                AesKdfRounds = 10,
            };

            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), options, TestContext.Current.CancellationToken);
            stream.Position = 0;
            var loaded = await KdbxFile.LoadAsync(stream, "password".AsMemory(), TestContext.Current.CancellationToken);

            Assert.Equal("secret", loaded.FindEntry(item => item.Title == "Entry")?.Password);
        }

        [Fact]
        public async Task Load_streams_xml_after_hmac_and_keeps_hmac_before_plaintext()
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Set("Notes", new string('n', 32 * 1024));
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken);
            stream.Position = 0;

            var loaded = await KdbxFile.LoadAsync(stream, "password".AsMemory(), TestContext.Current.CancellationToken);

            Assert.Equal(32 * 1024, loaded.FindEntry(item => item.Title == "Entry")?.Get("Notes").Length);
        }

        [Theory]
        [InlineData("keepass-rs-kdbx4-aes-kdf.kdbx", 1)]
        [InlineData("keepass-rs-kdbx4-argon2d.kdbx", 1)]
        [InlineData("keepass-rs-kdbx4-argon2id.kdbx", 1)]
        [InlineData("keepass-rs-kdbx4-argon2d-chacha20.kdbx", 1)]
        public async Task Load_and_save_round_trips_vendored_external_kdbx4_fixture(string fileName, int expectedEntryCount)
        {
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "kdbx", fileName);
            await using var input = File.OpenRead(path);
            var database = await KdbxFile.LoadAsync(input, "demopass".AsMemory(), TestContext.Current.CancellationToken);
            await using var output = new MemoryStream();

            await KdbxFile.SaveAsync(database, output, "demopass".AsMemory(), 10, TestContext.Current.CancellationToken);
            output.Position = 0;
            var reloaded = await KdbxFile.LoadAsync(output, "demopass".AsMemory(), TestContext.Current.CancellationToken);

            Assert.Equal(expectedEntryCount, reloaded.Root.Entries.Count);
        }

        [Theory]
        [InlineData(KdbxOuterCipher.Aes, KdbxCompression.None)]
        [InlineData(KdbxOuterCipher.Aes, KdbxCompression.GZip)]
        [InlineData(KdbxOuterCipher.ChaCha20, KdbxCompression.None)]
        [InlineData(KdbxOuterCipher.ChaCha20, KdbxCompression.GZip)]
        public async Task Save_streams_each_cipher_and_compression_combination(KdbxOuterCipher cipher, KdbxCompression compression)
        {
            var database = new KeePassDatabase();
            database.AddEntry("Entry").Set("Notes", new string('a', 4096));
            await using var stream = new MemoryStream();
            var options = new KdbxWriteOptions
            {
                Cipher = cipher,
                Compression = compression,
                AesKdfRounds = 10,
                HmacBlockBytes = 17,
            };

            await KdbxFile.SaveAsync(database, stream, "password".AsMemory(), options, TestContext.Current.CancellationToken);
            stream.Position = 0;
            var loaded = await KdbxFile.LoadAsync(
                stream,
                "password".AsMemory(),
                new KdbxReadOptions { MaxBlockBytes = 17 },
                TestContext.Current.CancellationToken);

            Assert.Equal(new string('a', 4096), loaded.FindEntry(item => item.Title == "Entry")?.Get("Notes"));
        }

        [Fact]
        public async Task Save_rejects_documents_that_cannot_be_saved_losslessly()
        {
            var database = new KeePassDatabase();
            database.FormatState.RequireLosslessPreservation("Unknown extension");
            await using var stream = new MemoryStream();

            var exception = await Assert.ThrowsAsync<KdbxFormatException>(
                () => KdbxFile.SaveAsync(database, stream, "password".AsMemory(), 10, TestContext.Current.CancellationToken));

            Assert.Equal(KdbxFailureKind.Unsupported, exception.Kind);
        }

        [Fact]
        public async Task Save_honors_cancellation_before_writing_payload()
        {
            var database = new KeePassDatabase();
            await using var destination = new MemoryStream();
            using var cancellation = new CancellationTokenSource();
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => KdbxFile.SaveAsync(database, destination, "password".AsMemory(), 10, cancellation.Token));
        }

        private sealed class PartialReadStream : MemoryStream
        {
            private readonly int maximumReadSize;

            public PartialReadStream(byte[] buffer, int maximumReadSize)
                : base(buffer, writable: false)
            {
                this.maximumReadSize = maximumReadSize;
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                return base.ReadAsync(buffer[..Math.Min(buffer.Length, this.maximumReadSize)], cancellationToken);
            }
        }

        private static KdbxCredentials CreateCredentials(bool includePassword, bool includeKeyFile, bool includeProvider)
        {
            var password = includePassword ? new KdbxPasswordCredential("password") : null;
            var providers = new List<IKdbxCredentialProvider>();
            if (includeKeyFile)
            {
                providers.Add(KdbxKeyFileCredential.FromBytes(Enumerable.Range(0, 32)
                    .Select(value => (byte)value)
                    .ToArray()));
            }

            if (includeProvider)
            {
                providers.Add(new TrackingProvider());
            }

            return new KdbxCredentials(password, [.. providers]);
        }

        private sealed class TrackingProvider : IKdbxCredentialProvider
        {
            public bool WasRequested
            {
                get; private set;
            }

            public ValueTask<byte[]> GetKeyComponentAsync(
                CancellationToken cancellationToken = default)
            {
                this.WasRequested = true;
                cancellationToken.ThrowIfCancellationRequested();
                return ValueTask.FromResult(Enumerable.Repeat((byte)42, 32).ToArray());
            }
        }

        private const string SourceMergeXml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><Group><UUID>ICEiIyQlJicoKSorLC0uLw==</UUID><Name>Source</Name><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><String><Key>Title</Key><Value>Source</Value></String></Entry></Group></Group></Root>";
        private const string TargetMergeXml = "<Root><Group><UUID>AQIDBAUGBwgJCgsMDQ4PEA==</UUID><Name>Root</Name><Group><UUID>ICEiIyQlJicoKSorLC0uLw==</UUID><Name>Source</Name></Group><Group><UUID>MDEyMzQ1Njc4OTo7PD0+Pw==</UUID><Name>Elsewhere</Name><Entry><UUID>EBESExQVFhcYGRobHB0eHw==</UUID><String><Key>Title</Key><Value>Target</Value></String></Entry></Group></Group></Root>";

        private static async Task<KeePassDatabase> ReadTreeAsync(string xml)
        {
            await using var stream = new MemoryStream(Encoding.UTF8.GetBytes(xml));
            using var reader = KdbxXml.CreateReader(stream);
            Assert.True(await reader.ReadAsync());
            var database = new KeePassDatabase();

            await KdbxXmlTreeCodec.ReadRootAsync(reader, database, cancellationToken: TestContext.Current.CancellationToken);

            return database;
        }
    }
}
