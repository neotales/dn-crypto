namespace Neotales.KeePass
{

    /// <summary>
    /// The bounds a reader puts on a KDBX file.
    /// </summary>
    /// <remarks>
    /// Everything in a KDBX file that is not the key is a number the file itself
    /// supplies: a total length, a header field length, a block size, a round count,
    /// an Argon2 memory cost, a declared payload size. Without a ceiling each of them
    /// is a way for a hostile file to spend a reader's memory or its CPU before
    /// anything is decrypted. Every ceiling here is checked before the work it
    /// bounds begins, not after.
    /// <para>
    /// The defaults accept an ordinary KeePass vault and refuse a hostile one. Raise
    /// a ceiling only for a file you trust.
    /// </para>
    /// </remarks>
    public sealed class KdbxReadOptions
    {
        /// <summary>
        /// Gets the limits a reader uses when a caller names none.
        /// </summary>
        public static KdbxReadOptions Default { get; } = new();

        /// <summary>
        /// Gets the largest total file size accepted, in bytes. The default is
        /// 64 MiB.
        /// </summary>
        /// <remarks>
        /// Applied against the stream's own length when it can seek, and against the
        /// running total when it cannot.
        /// </remarks>
        public int MaxInputBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>
        /// Gets the largest outer header accepted, in bytes. The default is 1 MiB.
        /// </summary>
        public int MaxHeaderBytes { get; init; } = 1024 * 1024;

        /// <summary>
        /// Gets the largest single HMAC-framed block accepted, in bytes. The default
        /// is 1 MiB.
        /// </summary>
        public int MaxBlockBytes { get; init; } = 1024 * 1024;

        /// <summary>Gets the maximum number of nonterminal payload blocks; the upstream-aligned default is 1,048,576.</summary>
        public int MaxBlocks { get; init; } = 1 << 20;

        /// <summary>
        /// Gets the largest decompressed payload accepted, in bytes. The default is 64 MiB.
        /// </summary>
        /// <remarks>
        /// This limit is independent of Argon2 memory.
        /// </remarks>
        public int MaxDecompressedBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>
        /// Gets the maximum number of AES-KDF rounds accepted while reading.
        /// </summary>
        /// <remarks>
        /// The upstream-aligned default is 100 million, which leaves headroom over the
        /// common 600,000-round setting while bounding attacker-chosen CPU work.
        /// Raise this explicitly only for a trusted, heavier vault.
        /// </remarks>
        public ulong MaxKdfRounds { get; init; } = 100_000_000;

        /// <summary>
        /// Gets the maximum number of Argon2 iterations accepted while reading.
        /// </summary>
        /// <remarks>
        /// Argon2 iterations have different CPU and memory cost from AES-KDF
        /// rounds, so this bound is separate. The upstream-aligned default is 4096.
        /// </remarks>
        public ulong MaxArgon2Iterations { get; init; } = 4096;

        /// <summary>Gets the Argon2 memory ceiling in bytes; the upstream-aligned default is 1 GiB.</summary>
        public int MaxArgon2MemoryBytes { get; init; } = 1024 * 1024 * 1024;

        /// <summary>Gets the Argon2 lane ceiling; the upstream-aligned default is 64.</summary>
        public int MaxArgon2Lanes { get; init; } = 64;

        /// <summary>Gets the Argon2 memory in KiB multiplied by iterations ceiling; the upstream-aligned default is 16,777,216.</summary>
        public ulong MaxArgon2WorkKilobytesTimesIterations { get; init; } = 16_777_216;

        /// <summary>
        /// Gets the largest XML document accepted, in bytes. The default is 64 MiB.
        /// </summary>
        public int MaxXmlBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>
        /// Gets the maximum XML depth at recursive group and history entries.
        /// The upstream-aligned default is 256 levels, counting the document root.
        /// </summary>
        public int MaxXmlDepth { get; init; } = 256;

        /// <summary>
        /// Gets the largest single protected binary accepted, in bytes. The default
        /// is 32 MiB.
        /// </summary>
        public int MaxAttachmentBytes { get; init; } = 32 * 1024 * 1024;

        /// <summary>
        /// Gets the largest total of all protected binaries accepted, in bytes. The
        /// default is 64 MiB.
        /// </summary>
        public int MaxTotalBinaryBytes { get; init; } = 64 * 1024 * 1024;

        /// <summary>
        /// Refuses a limit that could not be enforced.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">
        /// A limit is zero where at least one byte is required, negative where zero
        /// is meaningful, or an Argon2 iteration ceiling above
        /// <see cref="int.MaxValue"/>.
        /// </exception>
        internal void Validate()
        {
            if (this.MaxInputBytes < 68 || this.MaxHeaderBytes < 12 ||
                this.MaxBlockBytes < 1 || this.MaxBlocks < 1 || this.MaxDecompressedBytes < 1 ||
                this.MaxKdfRounds < 1 || this.MaxArgon2Iterations < 1 ||
                this.MaxArgon2MemoryBytes < 8192 || this.MaxArgon2Lanes < 1 ||
                this.MaxArgon2WorkKilobytesTimesIterations < 1 ||
                this.MaxArgon2Iterations > int.MaxValue || this.MaxXmlBytes < 1 || this.MaxXmlDepth < 1 ||
                this.MaxAttachmentBytes < 0 || this.MaxTotalBinaryBytes < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(KdbxReadOptions));
            }
        }
    }

    /// <summary>
    /// Why a KDBX operation failed.
    /// </summary>
    /// <remarks>
    /// A caller usually wants to tell three conditions apart: the file is damaged,
    /// the file uses something this library does not implement, or the file asks for
    /// more than the reader's limits allow. The third is the one that needs a
    /// different answer from the second — raising a limit is legitimate for a file
    /// you trust, and a database written by a newer tool is not.
    /// </remarks>
    public enum KdbxFailureKind
    {
        /// <summary>
        /// The file is not a well-formed KDBX document: a truncated field, a length
        /// that cannot be right, a value of the wrong variant type.
        /// </summary>
        Malformed,

        /// <summary>
        /// The file is well formed and uses something this library does not
        /// implement: a cipher, a key derivation function, an inner random stream or
        /// a compression algorithm that is not in the compatibility table.
        /// </summary>
        Unsupported,

        /// <summary>
        /// The file is well formed and within the format, but asks for more than a
        /// limit in <see cref="KdbxReadOptions"/> allows. Raising the limit is a
        /// decision about a file you trust.
        /// </summary>
        ResourceLimit,
    }

    /// <summary>
    /// The exception every KDBX refusal is reported as.
    /// </summary>
    /// <remarks>
    /// It derives from <see cref="IOException"/> because a database is a file, and a
    /// caller that is already handling "this file could not be read" does not need a
    /// second exception type for it. <see cref="Kind"/> is what distinguishes the
    /// three conditions above.
    /// </remarks>
    public sealed class KdbxFormatException : IOException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="KdbxFormatException"/> class.
        /// </summary>
        /// <param name="kind">Why the operation failed.</param>
        /// <param name="message">What was refused, and where.</param>
        public KdbxFormatException(KdbxFailureKind kind, string message)
            : base(message)
        {
            this.Kind = kind;
        }

        /// <summary>
        /// Gets why the operation failed: damaged, unimplemented, or over a limit.
        /// </summary>
        public KdbxFailureKind Kind
        {
            get;
        }
    }
}
