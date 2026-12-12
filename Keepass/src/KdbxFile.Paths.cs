namespace Neotales.KeePass
{
    /// <summary>Path-based operations for KDBX databases.</summary>
    public static partial class KdbxFile
    {
        /// <summary>Loads a database from a path using a password.</summary>
        /// <param name="path">The database file.</param>
        /// <param name="password">The master password.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The loaded database.</returns>
        public static async Task<KeePassDatabase> LoadAsync(string path, ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            return await LoadAsync(path, credentials, KdbxReadOptions.Default, cancellationToken);
        }

        /// <summary>Loads a database from a path with read options and a password.</summary>
        /// <param name="path">The database file.</param>
        /// <param name="password">The master password.</param>
        /// <param name="options">The read limits.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The loaded database.</returns>
        public static async Task<KeePassDatabase> LoadAsync(string path, ReadOnlyMemory<char> password, KdbxReadOptions options, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            return await LoadAsync(path, credentials, options, cancellationToken);
        }

        /// <summary>Loads a database from a path using credentials.</summary>
        /// <param name="path">The database file.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The loaded database.</returns>
        public static Task<KeePassDatabase> LoadAsync(string path, KdbxCredentials credentials, CancellationToken cancellationToken = default)
            => LoadAsync(path, credentials, KdbxReadOptions.Default, cancellationToken);

        /// <summary>Loads a database from a path using credentials and read options.</summary>
        /// <param name="path">The database file.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="options">The read limits.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>The loaded database, with its normalized source path recorded.</returns>
        public static async Task<KeePassDatabase> LoadAsync(string path, KdbxCredentials credentials, KdbxReadOptions options, CancellationToken cancellationToken = default)
        {
            var fullPath = Path.GetFullPath(path);
            await using var file = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
            var database = await LoadAsync(file, credentials, options, cancellationToken);
            database.SourcePath = fullPath;
            return database;
        }

        /// <summary>Saves to a path using a password and optional AES rounds.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The destination path.</param>
        /// <param name="password">The master password.</param>
        /// <param name="transformRounds">Explicit AES rounds, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>Existing files may only be replaced at the loaded source path. Lossy databases are refused. Identity checks prevent accidents, not adversarial local races: a TOCTOU window remains before replacement.</remarks>
        public static async Task SaveAsync(KeePassDatabase database, string path, ReadOnlyMemory<char> password, int? transformRounds = null, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsync(database, path, credentials, transformRounds, cancellationToken);
        }

        /// <summary>Saves to a path with a password and explicit options.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The destination path.</param>
        /// <param name="password">The master password.</param>
        /// <param name="options">Explicit options, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>Existing files may only be replaced at the source path; lossy databases are refused. The identity check is not protection against an adversarial local race.</remarks>
        public static async Task SaveAsync(KeePassDatabase database, string path, ReadOnlyMemory<char> password, KdbxWriteOptions? options, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsync(database, path, credentials, options, cancellationToken);
        }

        /// <summary>Saves to a path using credentials and optional AES rounds.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The destination path.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="transformRounds">Explicit AES rounds, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>Existing files may only be replaced at the source path; lossy databases are refused. The identity check is not protection against an adversarial local race.</remarks>
        public static Task SaveAsync(KeePassDatabase database, string path, KdbxCredentials credentials, int? transformRounds = null, CancellationToken cancellationToken = default)
            => SaveAsync(database, path, credentials, transformRounds.HasValue ? new KdbxWriteOptions { AesKdfRounds = transformRounds.Value } : null, cancellationToken);

        /// <summary>Saves to a path using credentials and explicit options.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The destination path.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="options">Explicit options, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>Existing files may only be replaced at the source path; lossy databases are refused. The identity check is not protection against an adversarial local race.</remarks>
        public static Task SaveAsync(KeePassDatabase database, string path, KdbxCredentials credentials, KdbxWriteOptions? options, CancellationToken cancellationToken = default)
            => SavePathAsync(database, path, credentials, options, false, cancellationToken);

        /// <summary>Writes a copy using a password and optional AES rounds.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The copy destination.</param>
        /// <param name="password">The master password.</param>
        /// <param name="transformRounds">Explicit AES rounds, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>The source path is not changed or overwritten. Lossy databases are refused. Identity checks do not protect against adversarial local races.</remarks>
        public static async Task SaveAsCopyAsync(KeePassDatabase database, string path, ReadOnlyMemory<char> password, int? transformRounds = null, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsCopyAsync(database, path, credentials, transformRounds, cancellationToken);
        }

        /// <summary>Writes a copy using a password and explicit options.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The copy destination.</param>
        /// <param name="password">The master password.</param>
        /// <param name="options">Explicit options, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>The source path is not changed or overwritten. Lossy databases are refused. Identity checks do not protect against adversarial local races.</remarks>
        public static async Task SaveAsCopyAsync(KeePassDatabase database, string path, ReadOnlyMemory<char> password, KdbxWriteOptions? options, CancellationToken cancellationToken = default)
        {
            using var credentials = new KdbxCredentials(new KdbxPasswordCredential(password.Span));
            await SaveAsCopyAsync(database, path, credentials, options, cancellationToken);
        }

        /// <summary>Writes a copy using credentials and optional AES rounds.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The copy destination.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="transformRounds">Explicit AES rounds, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>The source path is not changed or overwritten. Lossy databases are refused. Identity checks do not protect against adversarial local races.</remarks>
        public static Task SaveAsCopyAsync(KeePassDatabase database, string path, KdbxCredentials credentials, int? transformRounds = null, CancellationToken cancellationToken = default)
            => SaveAsCopyAsync(database, path, credentials, transformRounds.HasValue ? new KdbxWriteOptions { AesKdfRounds = transformRounds.Value } : null, cancellationToken);

        /// <summary>Writes a copy using credentials and explicit options.</summary>
        /// <param name="database">The database.</param>
        /// <param name="path">The copy destination.</param>
        /// <param name="credentials">The credentials.</param>
        /// <param name="options">Explicit options, or null to preserve settings.</param>
        /// <param name="cancellationToken">Cancels the operation.</param>
        /// <returns>A task for the save.</returns>
        /// <remarks>The source path is not changed or overwritten. Lossy databases are refused. Identity checks do not protect against adversarial local races.</remarks>
        public static Task SaveAsCopyAsync(KeePassDatabase database, string path, KdbxCredentials credentials, KdbxWriteOptions? options, CancellationToken cancellationToken = default)
            => SavePathAsync(database, path, credentials, options, true, cancellationToken);

        private static async Task SavePathAsync(KeePassDatabase database, string path, KdbxCredentials credentials, KdbxWriteOptions? options, bool copy, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(database);
            ArgumentNullException.ThrowIfNull(credentials);
            var fullPath = Path.GetFullPath(path);
            if (!database.FormatState.CanSaveLosslessly)
                throw new InvalidOperationException("The database cannot be saved losslessly.");
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var samePath = string.Equals(database.SourcePath, fullPath, comparison);

            // macOS commonly uses case-insensitive APFS; conservative copy
            // rejection is safer than overwriting a differently cased alias.
            // The overwrite guard remains case-sensitive on macOS so a
            // case-sensitive volume cannot authorize a different file.
            var aliasComparison = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            if (copy && database.SourcePath is not null &&
                (samePath || string.Equals(ResolvePath(database.SourcePath), ResolvePath(fullPath), aliasComparison)))
                throw new InvalidOperationException("The copy destination is the source path.");
            var before = GetIdentity(fullPath);
            if (!copy && before.exists && !samePath)
            {
                throw new InvalidOperationException(database.SourcePath is null
                    ? "The existing destination was not loaded from a path."
                    : "The existing destination is not the loaded source path.");
            }

            var temporary = Path.Combine(Path.GetDirectoryName(fullPath)!, $".{Guid.NewGuid():N}.tmp");
            var created = false;
            try
            {
                await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous))
                {
                    created = true;
                    await SaveAsync(database, stream, credentials, options, cancellationToken);
                    await stream.FlushAsync(cancellationToken);
                    stream.Flush(flushToDisk: true);
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (before != GetIdentity(fullPath))
                    throw new InvalidOperationException("The destination changed during the save.");
                if (before.exists)
                    File.Replace(temporary, fullPath, null);
                else
                    File.Move(temporary, fullPath);
                if (!copy)
                    database.SourcePath = fullPath;
            }
            finally
            {
                if (created)
                    File.Delete(temporary);
            }
        }

        private static (bool exists, long length, DateTime lastWriteTimeUtc) GetIdentity(string path)
        {
            var info = new FileInfo(path);
            return info.Exists ? (true, info.Length, info.LastWriteTimeUtc) : (false, 0, default);
        }

        private static string ResolvePath(string path)
        {
            return ResolvePath(path, 0);
        }

        private static string ResolvePath(string path, int links)
        {
            if (links > 40)
                throw new IOException("Too many symbolic links while resolving the destination.");
            path = Path.GetFullPath(path);
            var root = Path.GetPathRoot(path)!;
            var parent = Path.GetDirectoryName(path)!;
            var current = root;
            foreach (var part in parent[root.Length..].Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
            {
                if (part.Length == 0)
                    continue;
                current = Path.Combine(current, part);
                var target = new DirectoryInfo(current).ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                    current = ResolvePath(target.FullName, links + 1);
            }

            var result = Path.Combine(current, Path.GetFileName(path));
            if (File.Exists(result))
            {
                var target = new FileInfo(result).ResolveLinkTarget(returnFinalTarget: true);
                if (target is not null)
                    result = ResolvePath(target.FullName, links + 1);
            }

            return result;
        }
    }
}
