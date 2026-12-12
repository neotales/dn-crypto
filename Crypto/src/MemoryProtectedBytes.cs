using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// A byte buffer whose contents are held encrypted and are only decrypted into
    /// a transient buffer for as long as an operation needs them.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The instance holds no digest of the plaintext. A digest of a low-entropy
    /// secret is an offline verifier, so equality decrypts both sides into
    /// transient buffers and compares them in fixed time. Both buffers are cleared
    /// before the comparison returns.
    /// </para>
    /// <para>
    /// Encryption is delegated to a static <see cref="MemoryProtectionAction"/>
    /// rather than to an instance field, so changing the protection action with
    /// <see cref="SetDefaultMemoryProtectionAction"/> changes it for every
    /// instance, including the ones already holding data. Values protected under
    /// one action cannot be read under another.
    /// </para>
    /// <para>
    /// Every member that returns plaintext returns a caller-owned buffer that the
    /// caller is responsible for zeroing. The class is not sealed and the
    /// analyzer that would ask for it is suppressed because
    /// <see cref="MemoryProtectedText"/> derives from it.
    /// </para>
    /// </remarks>
    [SuppressMessage(
        "Microsoft.Design",
        "CA1819: Properties should not return arrays",
        Justification = "Arrays are only public ")]
    [SuppressMessage("Major Code Smell", "S4035:Classes implementing \"IEquatable<T>\" should be sealed")]
    public class MemoryProtectedBytes : IEquatable<MemoryProtectedBytes>, IDisposable
    {
        private static MemoryProtectionAction defaultAction = ChaCha20Instance.Generate();

        private static int blockGrowth = -1;

        private static long counter;

        private readonly long id;

        private byte[] data;

        private bool isDisposed;

        // ReSharper disable once MemberCanBeProtected.Global

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedBytes"/> class
        /// that holds no protected data.
        /// </summary>
        /// <remarks>
        /// An instance built this way holds no protected data. It exists so a derived
        /// type can initialise itself in stages, through <see cref="Init"/>.
        /// </remarks>
        public MemoryProtectedBytes()
        {
            System.Threading.Interlocked.Increment(ref counter);
            this.id = counter;
            this.data = [];
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedBytes"/> class
        /// over a copy of the given bytes.
        /// </summary>
        /// <param name="bytes">The plaintext to protect. It is copied, not retained.</param>
        /// <param name="encrypt">
        /// <see langword="true"/> to hold the bytes encrypted, which is the default;
        /// <see langword="false"/> to hold them in the clear.
        /// </param>
        public MemoryProtectedBytes(ReadOnlySpan<byte> bytes, bool encrypt = true)
            : this()
        {
            this.Init(bytes, encrypt);
        }

        /// <summary>Finalizes an instance of the <see cref="MemoryProtectedBytes"/> class.</summary>
        /// <remarks>
        /// A finalizer is not a substitute for <see cref="Dispose()"/>: it runs on an
        /// unpredictable schedule and never runs at all for an object kept alive to
        /// the end of the process. It is here so an instance the caller forgot still
        /// does not leave ciphertext in a heap that a later dump could read.
        /// </remarks>
        ~MemoryProtectedBytes()
        {
            this.Dispose(false);
        }

        /// <summary>
        /// Gets a process-unique identifier for this instance.
        /// </summary>
        /// <remarks>
        /// The identifier exists for diagnostics: an error report can name which
        /// instance held a value without naming the value. It is not a security
        /// property and must not be used as one.
        /// </remarks>
        public long Id => this.id;

        /// <summary>
        /// Gets or sets a value indicating whether the instance refuses further
        /// mutation.
        /// </summary>
        /// <remarks>
        /// This class never sets it. It exists so a derived type that wraps a
        /// read-only source can say so.
        /// </remarks>
        public bool IsReadOnly
        {
            get; protected set;
        }

        /// <summary>
        /// Gets or sets a value indicating whether the stored bytes are held
        /// encrypted.
        /// </summary>
        /// <remarks>
        /// <see langword="false"/> means the bytes are held in the clear, which is what
        /// the <c>encrypt: false</c> constructor overload asks for. Every protection
        /// member short circuits when this is <see langword="false"/>.
        /// </remarks>
        public bool IsProtected
        {
            get; protected set;
        }

        /// <summary>
        /// Gets or sets the length in bytes of the plaintext this instance holds.
        /// </summary>
        /// <remarks>
        /// The stored buffer may be longer than this, because the protection action is
        /// allowed to pad to a block size. Only the first <see cref="Length"/> bytes
        /// are plaintext.
        /// </remarks>
        public int Length
        {
            get; protected set;
        }

        /// <summary>
        /// Determines whether two instances hold the same plaintext.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when both hold the same plaintext, the same length and
        /// the same protection state; <see langword="false"/> otherwise, and when
        /// <paramref name="left"/> is <see langword="null"/>.
        /// </returns>
        public static bool operator ==(MemoryProtectedBytes? left, MemoryProtectedBytes? right)
        {
            return left?.Equals(right) == true;
        }

        /// <summary>
        /// Determines whether two instances hold different plaintext.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>The negation of <see cref="op_Equality"/>.</returns>
        public static bool operator !=(MemoryProtectedBytes? left, MemoryProtectedBytes? right)
        {
            return !(left == right);
        }

        /// <summary>
        /// Replaces the action used to protect memory, for every instance.
        /// </summary>
        /// <param name="action">The action to use.</param>
        /// <param name="blockGrowth">
        /// The block size to pad plaintext to before protecting it, or a value less
        /// than one for no padding. A block size is required by an action that
        /// operates on whole blocks, such as DPAPI.
        /// </param>
        /// <remarks>
        /// <para>
        /// The change is immediate and process wide, and it is not safe to call while
        /// other threads hold <see cref="MemoryProtectedBytes"/> instances: an
        /// instance protected under the old action cannot be read under the new one.
        /// </para>
        /// <para>
        /// This is a process wide setting because the default action is a single
        /// shared ChaCha20 instance. Call it during start-up, before any protected
        /// value exists.
        /// </para>
        /// </remarks>
        public static void SetDefaultMemoryProtectionAction(MemoryProtectionAction action, int blockGrowth = -1)
        {
            ChaCha20Instance.DisposeInstance();
            defaultAction = action;
            MemoryProtectedBytes.blockGrowth = blockGrowth;
        }

        /// <summary>
        /// Copies the plaintext into an array.
        /// </summary>
        /// <param name="array">The array to copy into.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="array"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="array"/> is shorter than <see cref="Length"/>.
        /// </exception>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public void CopyTo(byte[] array)
        {
            this.CheckDisposed();
            ArgumentNullException.ThrowIfNull(array);

            this.CopyTo(array.AsSpan());
        }

        /// <summary>
        /// Copies the plaintext into a span.
        /// </summary>
        /// <param name="destination">The span to copy into.</param>
        /// <remarks>
        /// The destination receives plaintext and is the caller's to zero. The
        /// transient decryption buffer is zeroed before this member returns, whatever
        /// happens inside it.
        /// </remarks>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="destination"/> is shorter than <see cref="Length"/>.
        /// </exception>
        /// <exception cref="CryptographicException">
        /// The protected payload is shorter than <see cref="Length"/>, which means the
        /// stored buffer has been modified.
        /// </exception>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public void CopyTo(Span<byte> destination)
        {
            this.CheckDisposed();
            if (destination.Length < this.Length)
                throw new ArgumentOutOfRangeException(nameof(destination));

            var decrypted = this.Decrypt(this.data);
            try
            {
                if (decrypted.Length < this.Length)
                    throw new CryptographicException("Protected payload is truncated.");

                decrypted[..this.Length].CopyTo(destination);
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Zeroes the protected buffer and releases the instance.
        /// </summary>
        /// <remarks>
        /// Every other member throws <see cref="ObjectDisposedException"/> afterwards.
        /// Disposing twice is safe.
        /// </remarks>
        public void Dispose()
        {
            this.Dispose(true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Determines whether an object holds the same plaintext as this instance.
        /// </summary>
        /// <param name="obj">The object to compare with.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="obj"/> is a
        /// <see cref="MemoryProtectedBytes"/> holding the same plaintext.
        /// </returns>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public override bool Equals(object? obj)
        {
            this.CheckDisposed();

            if (obj is MemoryProtectedBytes bytes)
                return this.Equals(bytes);

            return false;
        }

        /// <summary>
        /// Determines whether a span of bytes is this instance's plaintext.
        /// </summary>
        /// <param name="bytes">The candidate plaintext.</param>
        /// <returns><see langword="true"/> when the plaintexts match.</returns>
        /// <remarks>
        /// The comparison is over decrypted bytes and runs in fixed time, so the
        /// plaintext is compared without a stored digest. The transient buffer is
        /// cleared before this member returns. An empty span matches an empty
        /// instance without decrypting anything.
        /// </remarks>
        public bool Equals(ReadOnlySpan<byte> bytes)
        {
            this.CheckDisposed();
            if (bytes.IsEmpty && this.Length == 0)
                return true;

            if (bytes.Length != this.Length)
                return false;

            var decrypted = this.Decrypt();
            try
            {
                if (decrypted.Length < bytes.Length)
                    return false;

                return CryptographicOperations.FixedTimeEquals(
                    decrypted[..bytes.Length],
                    bytes);
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Determines whether another instance holds the same plaintext.
        /// </summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns><see langword="true"/> when the plaintexts match.</returns>
        /// <remarks>
        /// Instances with different protection states or different lengths are not
        /// equal, even when their plaintexts agree, because the two would decrypt to
        /// different things under a shared action. Two empty instances are equal.
        /// Equality copies the first plaintext before decrypting the second, so a
        /// protection action that reuses its buffer cannot make two different values
        /// compare equal. Both copies are cleared before this member returns, including
        /// when the second decryption throws; no plaintext digest is kept on either
        /// instance.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public bool Equals(MemoryProtectedBytes? other)
        {
            this.CheckDisposed();

            if (other is null)
                return false;

            if (this.IsProtected != other.IsProtected)
                return false;

            if (this.Length != other.Length)
                return false;

            if (this.Length == 0)
                return true;

            var left = this.Decrypt();
            byte[] leftCopy;
            try
            {
                if (left.Length < this.Length)
                    return false;

                leftCopy = left[..this.Length].ToArray();
            }
            finally
            {
                ZeroTransient(left);
            }

            byte[]? rightCopy = null;
            try
            {
                var right = other.Decrypt();
                try
                {
                    if (right.Length < other.Length)
                        return false;

                    rightCopy = right[..other.Length].ToArray();
                }
                finally
                {
                    ZeroTransient(right);
                }

                return CryptographicOperations.FixedTimeEquals(leftCopy, rightCopy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(leftCopy);
                if (rightCopy is not null)
                {
                    CryptographicOperations.ZeroMemory(rightCopy);
                }
            }
        }

        /// <summary>
        /// Returns a hash code consistent with <see cref="Equals(MemoryProtectedBytes?)"/>.
        /// </summary>
        /// <returns>
        /// A hash code derived from the length and protection state, never from the
        /// plaintext.
        /// </returns>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public override int GetHashCode()
        {
            this.CheckDisposed();

            return HashCode.Combine(this.Length, this.IsProtected);
        }

        /// <summary>
        /// Returns a copy of the plaintext.
        /// </summary>
        /// <returns>A new array holding the plaintext.</returns>
        /// <remarks>
        /// The returned array is ordinary managed memory the caller owns. Zero it when
        /// the value is no longer needed.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        public virtual byte[] ToArray()
        {
            this.CheckDisposed();

            var copy = new byte[this.Length];
            this.CopyTo(copy.AsSpan());
            return copy;
        }

        /// <summary>
        /// Overwrites a span with zeros.
        /// </summary>
        /// <param name="bytes">The span to clear.</param>
        /// <remarks>
        /// A span is a view onto someone else's buffer, so it cannot be pinned by a
        /// derived type. The reference is taken to obtain a writable span the
        /// runtime will not elide, and <see cref="CryptographicOperations.ZeroMemory"/>
        /// performs the write the JIT is not permitted to remove as dead.
        /// </remarks>
        protected static void ZeroTransient(ReadOnlySpan<byte> bytes)
        {
            if (bytes.IsEmpty)
                return;

            CryptographicOperations.ZeroMemory(
                MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(bytes), bytes.Length));
        }

        /// <summary>
        /// Protects a span with the configured action.
        /// </summary>
        /// <param name="bytes">The plaintext.</param>
        /// <returns>The protected bytes.</returns>
        /// <remarks>
        /// Returns the input unchanged when the instance is unprotected or the input is
        /// empty. The returned span borrows a buffer owned by the action, not by this
        /// instance.
        /// </remarks>
        protected virtual ReadOnlySpan<byte> Encrypt(ReadOnlySpan<byte> bytes)
        {
            if (!this.IsProtected || bytes.Length == 0)
                return bytes;

            return defaultAction(bytes, this, MemoryProtectionActionType.Encrypt);
        }

        /// <summary>
        /// Unprotects the stored buffer.
        /// </summary>
        /// <returns>The plaintext.</returns>
        /// <remarks>
        /// The returned span borrows a buffer the action owns, or is a fresh copy when
        /// the value is held in the clear; the caller owns a copy and should clear it.
        /// A caller that needs it longer must copy it.
        /// </remarks>
        protected virtual ReadOnlySpan<byte> Decrypt()
        {
            return this.Decrypt(this.data.AsSpan());
        }

        /// <summary>
        /// Unprotects a span with the configured action.
        /// </summary>
        /// <param name="bytes">The protected bytes.</param>
        /// <returns>The plaintext.</returns>
        /// <remarks>
        /// Returns a copy when the instance is unprotected, so a caller that zeroes
        /// the returned span does not erase the stored value. Returns the input
        /// unchanged when the input is empty. Otherwise the returned span borrows a
        /// buffer owned by the action, so it is only valid until the next call on the
        /// same action.
        /// </remarks>
        protected virtual ReadOnlySpan<byte> Decrypt(ReadOnlySpan<byte> bytes)
        {
            if (bytes.IsEmpty)
                return bytes;

            if (!this.IsProtected)
                return bytes.ToArray();

            return defaultAction(bytes, this, MemoryProtectionActionType.Decrypt);
        }

        /// <summary>
        /// Records the plaintext and replaces the stored buffer with a protected copy.
        /// </summary>
        /// <param name="decryptedBytes">The plaintext to protect.</param>
        /// <remarks>
        /// A derived type that overrides <see cref="Encrypt"/> to a block oriented
        /// action is expected to set <c>blockGrowth</c> rather than pad here.
        /// </remarks>
        protected virtual void Update(ReadOnlySpan<byte> decryptedBytes)
        {
            this.Length = decryptedBytes.Length;

            // required for certain encryption types such as
            // DPAPI. DPAPI requires blocks of 16.
            if (blockGrowth > 0)
            {
                decryptedBytes = Grow(decryptedBytes, blockGrowth);
            }

            var encrypted = this.Encrypt(decryptedBytes);
            this.data = encrypted.ToArray();
        }

        /// <summary>
        /// Initialises the instance over a copy of the given bytes.
        /// </summary>
        /// <param name="bytes">The plaintext to protect. It is copied, not retained.</param>
        /// <param name="encrypt">
        /// <see langword="true"/> to hold the bytes encrypted.
        /// </param>
        protected void Init(ReadOnlySpan<byte> bytes, bool encrypt = true)
        {
            this.IsProtected = encrypt;
            this.Update(bytes);
        }

        /// <summary>
        /// Throws when the instance has been disposed.
        /// </summary>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        protected virtual void CheckDisposed()
        {
            ObjectDisposedException.ThrowIf(this.isDisposed, this);
        }

        /// <summary>
        /// Zeroes the stored buffer.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="Dispose()"/> rather than
        /// from a finalizer.
        /// </param>
        /// <remarks>
        /// The work happens on both paths. A finalizer is the last chance to clear
        /// memory, and the only argument it cannot act on is the managed resources it
        /// may not touch.
        /// </remarks>
        protected virtual void Dispose(bool disposing)
        {
            if (this.isDisposed)
                return;

            CryptographicOperations.ZeroMemory(this.data);

            this.isDisposed = true;
        }

        private static ReadOnlySpan<byte> Grow(ReadOnlySpan<byte> binary, int blockSize)
        {
            return Grow(binary, binary.Length, blockSize);
        }

        private static ReadOnlySpan<byte> Grow(ReadOnlySpan<byte> binary, int length, int blockSize)
        {
            int blocks = binary.Length / blockSize;
            int size = blocks * blockSize;
            if (size <= length)
            {
                while (size < length)
                {
                    blocks++;
                    size = blocks * blockSize;
                }
            }

            Span<byte> span = new byte[blocks * blockSize];
            binary.CopyTo(span);
            return span;
        }
    }
}
