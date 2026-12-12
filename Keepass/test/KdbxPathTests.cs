namespace Neotales.KeePass.Tests
{
    public class KdbxPathTests
    {
        [Fact]
        public async Task Copy_rejects_alias_whose_target_contains_another_symlink()
        {
            if (OperatingSystem.IsWindows())
                return;
            var token = TestContext.Current.CancellationToken;
            var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            var real = Path.Combine(directory, "real");
            var prefix = Path.Combine(directory, "prefix");
            Directory.CreateDirectory(real);
            try
            {
                Directory.CreateSymbolicLink(prefix, real);
                var vault = Path.Combine(prefix, "vault");
                Directory.CreateDirectory(vault);
                Directory.CreateSymbolicLink(Path.Combine(prefix, "alias"), vault);
                var source = Path.Combine(vault, "source.kdbx");
                using var database = new KeePassDatabase();
                await KdbxFile.SaveAsync(database, source, "synthetic password".AsMemory(), 10, token);
                var original = await File.ReadAllBytesAsync(source, token);
                await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsCopyAsync(database, Path.Combine(prefix, "alias", "source.kdbx"), "synthetic password".AsMemory(), 10, token));
                Assert.Equal(original, await File.ReadAllBytesAsync(source, token));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public async Task Changed_destination_is_not_replaced()
        {
            var token = TestContext.Current.CancellationToken;
            var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                var source = Path.Combine(directory, "source.kdbx");
                using var database = new KeePassDatabase();
                await KdbxFile.SaveAsync(database, source, "synthetic password".AsMemory(), 10, token);
                byte[] replacement = [4, 5, 6];
                using var credentials = new KdbxCredentials(null, new ChangingProvider(source, replacement));
                await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsync(database, source, credentials, 10, token));
                Assert.Equal(replacement, await File.ReadAllBytesAsync(source, token));
                Assert.Single(Directory.GetFiles(directory));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public async Task Copy_rejects_source_through_directory_symlink()
        {
            if (OperatingSystem.IsWindows())
                return;
            var token = TestContext.Current.CancellationToken;
            var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            var real = Path.Combine(directory, "real");
            var alias = Path.Combine(directory, "alias");
            Directory.CreateDirectory(real);
            try
            {
                Directory.CreateSymbolicLink(alias, real);
                var source = Path.Combine(real, "source.kdbx");
                using var database = new KeePassDatabase();
                await KdbxFile.SaveAsync(database, source, "synthetic password".AsMemory(), 10, token);
                var original = await File.ReadAllBytesAsync(source, token);
                await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsCopyAsync(database, Path.Combine(alias, "source.kdbx"), "synthetic password".AsMemory(), 10, token));
                Assert.Equal(original, await File.ReadAllBytesAsync(source, token));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public async Task Path_save_guards_originals_and_copy_preserves_source()
        {
            var token = TestContext.Current.CancellationToken;
            var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                var source = Path.Combine(directory, "source.kdbx");
                var other = Path.Combine(directory, "other.kdbx");
                var copy = Path.Combine(directory, "copy.kdbx");
                using var original = new KeePassDatabase();
                original.AddEntry("Example");
                await KdbxFile.SaveAsync(original, source, "synthetic password".AsMemory(), 10, token);
                Assert.Equal(source, original.SourcePath);
                using var loaded = await KdbxFile.LoadAsync(source, "synthetic password".AsMemory(), token);
                await KdbxFile.SaveAsync(loaded, source, "synthetic password".AsMemory(), cancellationToken: token);
                using var reloaded = await KdbxFile.LoadAsync(source, "synthetic password".AsMemory(), token);
                Assert.Equal("Example", Assert.Single(reloaded.Root.Entries).Title);
                byte[] sentinel = [1, 2, 3];
                await File.WriteAllBytesAsync(other, sentinel, token);
                using var newDatabase = new KeePassDatabase();
                newDatabase.AddEntry("Copy");
                await using var stream = File.OpenRead(source);
                using var streamed = await KdbxFile.LoadAsync(stream, "synthetic password".AsMemory(), token);
                Assert.Null(streamed.SourcePath);
                foreach (var database in new[] { newDatabase, streamed, loaded })
                {
                    await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsync(database, other, "synthetic password".AsMemory(), 10, token));
                    Assert.Equal(sentinel, await File.ReadAllBytesAsync(other, token));
                    var sourceBefore = await File.ReadAllBytesAsync(source, token);
                    var previousSource = database.SourcePath;
                    await KdbxFile.SaveAsCopyAsync(database, copy, "synthetic password".AsMemory(), 10, token);
                    Assert.Equal(previousSource, database.SourcePath);
                    Assert.Equal(sourceBefore, await File.ReadAllBytesAsync(source, token));
                    using var copyDb = await KdbxFile.LoadAsync(copy, "synthetic password".AsMemory(), token);
                    Assert.Equal(Assert.Single(database.Root.Entries).Title, Assert.Single(copyDb.Root.Entries).Title);
                }

                await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsCopyAsync(loaded, source, "synthetic password".AsMemory(), 10, token));
                Assert.Equal(3, Directory.GetFiles(directory).Length);
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        [Fact]
        public async Task Lossy_and_invalid_databases_leave_targets_unchanged()
        {
            var token = TestContext.Current.CancellationToken;
            var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            try
            {
                var source = Path.Combine(directory, "source.kdbx");
                var missing = Path.Combine(directory, "missing.kdbx");
                using var original = new KeePassDatabase();
                await KdbxFile.SaveAsync(original, source, "synthetic password".AsMemory(), 10, token);
                var bytes = await File.ReadAllBytesAsync(source, token);
                using var lossy = await KdbxFile.LoadAsync(source, "synthetic password".AsMemory(), token);
                lossy.FormatState.RequireLosslessPreservation("unknown");
                foreach (var path in new[] { source, missing })
                {
                    await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsync(lossy, path, "synthetic password".AsMemory(), 10, token));
                    await Assert.ThrowsAsync<InvalidOperationException>(() => KdbxFile.SaveAsCopyAsync(lossy, path, "synthetic password".AsMemory(), 10, token));
                }

                using var invalid = await KdbxFile.LoadAsync(source, "synthetic password".AsMemory(), token);
                invalid.Root.AddEntry("Invalid").AddAttachmentReference("missing", 0);
                await Assert.ThrowsAsync<KdbxFormatException>(() => KdbxFile.SaveAsync(invalid, source, "synthetic password".AsMemory(), 10, token));
                Assert.Equal(bytes, await File.ReadAllBytesAsync(source, token));
                Assert.False(File.Exists(missing));
                Assert.Single(Directory.GetFiles(directory));
            }
            finally
            {
                Directory.Delete(directory, true);
            }
        }

        private sealed class ChangingProvider(string path, byte[] replacement) : IKdbxCredentialProvider
        {
            public async ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default)
            {
                await File.WriteAllBytesAsync(path, replacement, cancellationToken);
                return new byte[32];
            }
        }
    }
}
