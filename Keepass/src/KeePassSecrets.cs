using System.Security.Cryptography;
using System.Text;

namespace Neotales.KeePass
{

    /// <summary>
    /// One KDBX string value, held so that a protected one is not sitting in the
    /// managed heap in the clear while a database is open.
    /// </summary>
    /// <remarks>
    /// KDBX marks a string protected or not, and the distinction is a property of the
    /// database, not of the value: the same field is protected in one group and not
    /// in another. A protected value is therefore held under a per-value
    /// ChaCha20 key and nonce generated at construction, and revealed into a buffer
    /// the caller supplies, a buffer this type clears, or a <see cref="string"/> or
    /// <c>char[]</c> it cannot clear.
    /// <para>
    /// The last sentence is the important one. <see cref="RevealText"/> produces a
    /// <see cref="string"/>, which .NET cannot wipe, and a password that has become
    /// a string stays in the heap until the collector takes it. Prefer
    /// <see cref="RevealBytes"/>, <see cref="ReadBytes"/> or
    /// <see cref="ReadChars"/> wherever a string is not required.
    /// </para>
    /// <para>
    /// This type has a finalizer as a backstop, which is a safety net and not a
    /// substitute for disposing. Disposing a loaded database disposes every value
    /// beneath it.
    /// </para>
    /// </remarks>
    public sealed class ProtectedValue : IDisposable
    {
        private readonly int length;
        private byte[]? data;
        private byte[]? key;
        private byte[]? nonce;

        /// <summary>
        /// Initializes a new instance of the <see cref="ProtectedValue"/> class.
        /// </summary>
        /// <param name="data">The bytes, which are copied.</param>
        /// <param name="isProtected">
        /// <see langword="true"/> to hold the copy protected in memory, under a key
        /// and nonce generated here.
        /// </param>
        internal ProtectedValue(ReadOnlySpan<byte> data, bool isProtected)
        {
            this.IsProtected = isProtected;
            this.length = data.Length;
            this.data = data.ToArray();
            KdbxMemoryTestHooks.TrackSensitiveBuffer(this.data);
            if (isProtected)
            {
                this.key = RandomNumberGenerator.GetBytes(32);
                this.nonce = RandomNumberGenerator.GetBytes(12);
                KdbxMemoryTestHooks.TrackSensitiveBuffer(this.key);
                KdbxMemoryTestHooks.TrackSensitiveBuffer(this.nonce);
                using var cipher = KdbxChaCha20.CreateOuter(this.key, this.nonce);
                cipher.Transform(this.data);
            }
        }

        /// <summary>
        /// Finalizes an instance of the <see cref="ProtectedValue"/> class.
        /// The safety net for a value whose owner never disposed it, so that it
        /// cannot outlive its database in the clear by accident.
        /// </summary>
        ~ProtectedValue()
        {
            this.Dispose(false);
        }

        /// <summary>
        /// Gets a value indicating whether KDBX marks this value protected.
        /// </summary>
        public bool IsProtected
        {
            get;
        }

        /// <summary>
        /// Gets the length in bytes of the plaintext, which is fixed at construction.
        /// </summary>
        public int Length => this.length;

        /// <summary>
        /// Gets a value indicating whether this value has been disposed.
        /// </summary>
        public bool IsDisposed => this.data is null;

        /// <summary>
        /// Creates a value from text, encoding it as UTF-8.
        /// </summary>
        /// <param name="value">The text.</param>
        /// <param name="isProtected">
        /// <see langword="true"/> to hold the value protected in memory.
        /// <see langword="false"/>, the default, matches what assigning the
        /// <c>Password</c> property of an entry does: KeePass treats an unprotected
        /// password as "not secret".
        /// </param>
        /// <returns>The value, which the caller is responsible for disposing.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="value"/> is <see langword="null"/>.</exception>
        public static ProtectedValue FromText(string value, bool isProtected = false)
        {
            ArgumentNullException.ThrowIfNull(value);
            var bytes = Encoding.UTF8.GetBytes(value);
            KdbxMemoryTestHooks.TrackSensitiveBuffer(bytes);
            try
            {
                return new ProtectedValue(bytes, isProtected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Creates a value from bytes.
        /// </summary>
        /// <param name="value">The bytes, which are copied.</param>
        /// <param name="isProtected">
        /// <see langword="true"/> to hold the value protected in memory.
        /// </param>
        /// <returns>The value, which the caller is responsible for disposing.</returns>
        public static ProtectedValue FromBytes(ReadOnlySpan<byte> value, bool isProtected = false)
        {
            return new ProtectedValue(value, isProtected);
        }

        /// <summary>
        /// Reveals the plaintext into a buffer the caller owns.
        /// </summary>
        /// <param name="destination">
        /// At least <see cref="Length"/> bytes. Only that many are written, and the
        /// rest of the buffer is left as the caller had it.
        /// </param>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is shorter than <see cref="Length"/>.</exception>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public void CopyTo(Span<byte> destination)
        {
            if (destination.Length < this.length)
            {
                throw new ArgumentException("The destination is too small.", nameof(destination));
            }

            this.CopyData(destination);
        }

        /// <summary>
        /// Reveals the plaintext as a string.
        /// </summary>
        /// <returns>
        /// The text. This is a <see cref="string"/>, which .NET cannot clear, so a
        /// secret that has been through this method stays in the managed heap until
        /// the collector takes it. Use <see cref="ReadChars"/> or
        /// <see cref="RevealBytes"/> where a string is not required.
        /// </returns>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public string RevealText()
        {
            var bytes = this.RevealBytes();
            try
            {
                return Encoding.UTF8.GetString(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Reveals the plaintext into a new array.
        /// </summary>
        /// <returns>
        /// A new array of <see cref="Length"/> bytes, which the caller is
        /// responsible for clearing. It is offered to the zeroization observer.
        /// </returns>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public byte[] RevealBytes()
        {
            var result = new byte[this.length];
            KdbxMemoryTestHooks.TrackSensitiveBuffer(result);
            this.CopyData(result);
            return result;
        }

        /// <summary>
        /// Reveals the plaintext into a new character array.
        /// </summary>
        /// <returns>
        /// A new array of characters, which the caller is responsible for clearing.
        /// A <see cref="char"/> array can be cleared, which a string cannot, so this
        /// is better than <see cref="RevealText"/> when the value is a secret.
        /// </returns>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public char[] RevealChars()
        {
            var bytes = this.RevealBytes();
            try
            {
                return Encoding.UTF8.GetChars(bytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Reveals the plaintext into a buffer the caller owns and reports how many
        /// bytes were written.
        /// </summary>
        /// <param name="destination">At least <see cref="Length"/> bytes.</param>
        /// <returns>Always <see cref="Length"/>.</returns>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is shorter than <see cref="Length"/>.</exception>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public int ReadBytes(Span<byte> destination)
        {
            this.CopyTo(destination);
            return this.length;
        }

        /// <summary>
        /// Reveals the plaintext as UTF-16 characters into a buffer the caller owns.
        /// </summary>
        /// <param name="destination">The characters are written here.</param>
        /// <returns>
        /// The number of characters written, which is at most
        /// <paramref name="destination"/>'s length. A buffer too short for the
        /// characters truncates rather than throwing, because a character count and
        /// a byte count are not the same thing and the format only fixes the latter.
        /// </returns>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public int ReadChars(Span<char> destination)
        {
            var bytes = this.RevealBytes();
            try
            {
                var written = Encoding.UTF8.GetChars(bytes, destination);
                return written;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Creates an independent copy, with its own key and nonce if this value is
        /// protected.
        /// </summary>
        /// <returns>A new value holding the same plaintext and the same protection.</returns>
        /// <exception cref="ObjectDisposedException">This value has been disposed.</exception>
        public ProtectedValue Clone()
        {
            var bytes = this.RevealBytes();
            try
            {
                return new ProtectedValue(bytes, this.IsProtected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Clears the stored bytes, the key and the nonce. Disposing twice is
        /// harmless.
        /// </summary>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Gets the bytes as they are held, which are transformed when the value is
        /// protected. This is what a writer writes.
        /// </summary>
        internal byte[] StoredData => this.data ?? [];

        private void Dispose(bool disposing)
        {
            if (this.data is null)
            {
                return;
            }

            CryptographicOperations.ZeroMemory(this.data);
            this.data = null;
            if (this.key is not null)
            {
                CryptographicOperations.ZeroMemory(this.key);
            }

            if (this.nonce is not null)
            {
                CryptographicOperations.ZeroMemory(this.nonce);
            }

            this.key = null;
            this.nonce = null;
        }

        private void CopyData(Span<byte> destination)
        {
            var source = this.data ?? throw new ObjectDisposedException(nameof(ProtectedValue));
            source.CopyTo(destination);
            if (!this.IsProtected)
            {
                return;
            }

            using var cipher = KdbxChaCha20.CreateOuter(this.key!, this.nonce!);
            cipher.Transform(destination[..this.length]);
        }
    }

    /// <summary>
    /// One entry of a database's binary pool: the bytes behind an attachment, a
    /// custom icon or a KDBX 3 inline binary.
    /// </summary>
    /// <remarks>
    /// A record holds its bytes in a <see cref="ProtectedValue"/>, so it is protected
    /// in memory exactly when the file marked the binary protected, and it is
    /// cleared when it is disposed. The pool owns its records and disposes them.
    /// </remarks>
    public sealed class KeePassBinaryRecord : IDisposable
    {
        private ProtectedValue? value;

        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassBinaryRecord"/> class.
        /// </summary>
        /// <param name="data">The bytes, which are copied.</param>
        /// <param name="isProtected">
        /// <see langword="true"/> to hold the copy protected in memory.
        /// </param>
        internal KeePassBinaryRecord(ReadOnlySpan<byte> data, bool isProtected)
        {
            this.value = new ProtectedValue(data, isProtected);
            this.IsProtected = isProtected;
        }

        /// <summary>
        /// Finalizes an instance of the <see cref="KeePassBinaryRecord"/> class.
        /// The safety net for a record whose owner never disposed it.
        /// </summary>
        ~KeePassBinaryRecord()
        {
            this.Dispose(false);
        }

        /// <summary>
        /// Gets a value indicating whether KDBX marks this binary protected.
        /// </summary>
        public bool IsProtected
        {
            get;
        }

        /// <summary>
        /// Gets the length in bytes of the plaintext.
        /// </summary>
        public int Length => this.GetValue().Length;

        /// <summary>
        /// Gets a value indicating whether this record has been disposed.
        /// </summary>
        public bool IsDisposed => this.value is null;

        /// <summary>
        /// Reveals the bytes into a buffer the caller owns.
        /// </summary>
        /// <param name="destination">At least <see cref="Length"/> bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="destination"/> is too small.</exception>
        /// <exception cref="ObjectDisposedException">This record has been disposed.</exception>
        public void CopyTo(Span<byte> destination)
        {
            this.GetValue().CopyTo(destination);
        }

        /// <summary>
        /// Creates an independent copy, with its own key and nonce if this record is
        /// protected.
        /// </summary>
        /// <returns>A new record holding the same bytes and the same protection.</returns>
        /// <exception cref="ObjectDisposedException">This record has been disposed.</exception>
        public KeePassBinaryRecord Clone()
        {
            var bytes = this.GetValue().RevealBytes();
            KdbxMemoryTestHooks.TrackSensitiveBuffer(bytes);
            try
            {
                return new KeePassBinaryRecord(bytes, this.IsProtected);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Clears the bytes. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Gets the bytes as they are held, which are transformed when the record is
        /// protected. This is what a writer writes.
        /// </summary>
        internal byte[] StoredData => this.GetValue().StoredData;

        private void Dispose(bool disposing)
        {
            var value = this.value;
            if (value is null)
            {
                return;
            }

            value.Dispose();
            this.value = null;
        }

        private ProtectedValue GetValue()
        {
            return this.value ?? throw new ObjectDisposedException(nameof(KeePassBinaryRecord));
        }
    }

    /// <summary>
    /// A database's binary pool: the ordered list of protected binaries its entries
    /// and groups refer to by index.
    /// </summary>
    /// <remarks>
    /// KDBX stores every binary once, in the inner header, and refers to it by
    /// index. The order is part of the file: a database read and written without
    /// reordering its pool round trips exactly. Disposing the pool disposes every
    /// record in it.
    /// </remarks>
    public sealed class KeePassBinaryPool : IDisposable
    {
        private readonly List<KeePassBinaryRecord> records = [];

        /// <summary>
        /// Gets the records in pool order. The index of a record is the reference an
        /// entry uses.
        /// </summary>
        public IReadOnlyList<KeePassBinaryRecord> Records => this.records;

        /// <summary>
        /// Appends a record to the pool.
        /// </summary>
        /// <param name="data">The bytes, which are copied.</param>
        /// <param name="isProtected">
        /// <see langword="true"/> to hold the bytes protected in memory and mark
        /// them protected in the file.
        /// </param>
        /// <returns>The record that was added.</returns>
        public KeePassBinaryRecord Add(ReadOnlySpan<byte> data, bool isProtected = false)
        {
            var record = new KeePassBinaryRecord(data, isProtected);
            this.records.Add(record);
            return record;
        }

        /// <summary>
        /// Disposes every record in the pool. Disposing twice is harmless.
        /// </summary>
        public void Dispose()
        {
            foreach (var record in this.records)
            {
                record.Dispose();
            }
        }
    }

    /// <summary>
    /// A file attached to an entry or a group.
    /// </summary>
    /// <remarks>
    /// A KDBX 4 attachment names an index into the database's binary pool; a KDBX 3
    /// inline attachment carries the bytes itself. The two constructors here are the
    /// two shapes, and <see cref="Binary"/> is populated from the pool when a document
    /// is read.
    /// </remarks>
    public sealed class KeePassAttachment
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassAttachment"/> class
        /// that refers to an existing record in the binary pool.
        /// </summary>
        /// <param name="name">The file name shown in a client.</param>
        /// <param name="binary">The record holding the bytes.</param>
        /// <exception cref="ArgumentException"><paramref name="name"/> is null, empty or whitespace.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="binary"/> is <see langword="null"/>.</exception>
        public KeePassAttachment(string name, KeePassBinaryRecord binary)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            ArgumentNullException.ThrowIfNull(binary);
            this.Name = name;
            this.Binary = binary;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="KeePassAttachment"/> class
        /// document does.
        /// </summary>
        /// <param name="name">The file name shown in a client.</param>
        /// <param name="binaryReference">The index into <see cref="KeePassBinaryPool.Records"/>.</param>
        /// <exception cref="ArgumentException"><paramref name="name"/> is null, empty or whitespace.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="binaryReference"/> is negative.</exception>
        public KeePassAttachment(string name, int binaryReference)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(name);
            ArgumentOutOfRangeException.ThrowIfNegative(binaryReference);
            this.Name = name;
            this.BinaryReference = binaryReference;
        }

        /// <summary>
        /// Gets or sets the file name a client shows. An attachment's name is part of
        /// the document and is not derived from the bytes.
        /// </summary>
        public string Name
        {
            get; set;
        }

        /// <summary>
        /// Gets the record holding the bytes, when one has been resolved, and
        /// <see langword="null"/> for an attachment that is only a pool reference.
        /// </summary>
        public KeePassBinaryRecord? Binary
        {
            get; internal set;
        }

        /// <summary>
        /// Gets the index into the binary pool, when this attachment is a reference
        /// and not a resolved record.
        /// </summary>
        public int? BinaryReference
        {
            get; internal set;
        }
    }
}
