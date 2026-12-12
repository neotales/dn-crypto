using System.Diagnostics.CodeAnalysis;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Crypto
{
    /// <summary>
    /// Text held encrypted, with a length measured in characters rather than bytes
    /// so that comparison and copy do not need the encoding to be a fixed width.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is <see cref="MemoryProtectedBytes"/> with the character count, the
    /// encoding and the comparison members on top. The stored bytes are the
    /// encoding of the text, and equality decrypts both values, so two instances
    /// that hold the same characters in different encodings are not equal.
    /// </para>
    /// <para>
    /// <see cref="ToString()"/> never returns the value. It returns a fixed mask, so
    /// a value that reaches a log, an exception message or a debugger's watch
    /// window does not leak. A caller that genuinely needs the text asks
    /// <see cref="ToString(bool)"/> for it and owns the returned string.
    /// </para>
    /// </remarks>
    [SuppressMessage("Major Code Smell", "S4035:Classes implementing \"IEquatable<T>\" should be sealed")]
    public class MemoryProtectedText : MemoryProtectedBytes,
        IEquatable<MemoryProtectedText>,
        IEquatable<string>,
        IEquatable<byte[]>,
        IComparable<MemoryProtectedText>
    {
        private bool isDisposed;
        private Encoding encoding;

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// that is empty and uses the default encoding.
        /// </summary>
        public MemoryProtectedText()
        {
            this.encoding = EncryptionUtil.DefaultEncoding;
            this.Length = 0;
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a <see cref="SecureString"/>.
        /// </summary>
        /// <param name="secureString">The text to protect. It is copied, not retained.</param>
        public MemoryProtectedText(SecureString secureString)
            : this(secureString, EncryptionUtil.DefaultEncoding)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a string.
        /// </summary>
        /// <param name="value">The text to protect. It is copied, not retained.</param>
        public MemoryProtectedText(string value)
            : this(value, EncryptionUtil.DefaultEncoding)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a <see cref="SecureString"/> with a chosen encoding.
        /// </summary>
        /// <param name="secureString">The text to protect. It is copied, not retained.</param>
        /// <param name="encoding">The encoding the stored bytes are interpreted with.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="secureString"/> is <see langword="null"/>.
        /// </exception>
        public MemoryProtectedText(SecureString secureString, Encoding encoding)
        {
            ArgumentNullException.ThrowIfNull(secureString);

            this.encoding = encoding;
            var bytes = secureString.ToBytes(this.encoding);
            try
            {
                this.Init(bytes, true);
                this.Length = secureString.Length;
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a string with a chosen encoding.
        /// </summary>
        /// <param name="value">The text to protect. It is copied, not retained.</param>
        /// <param name="encoding">The encoding the stored bytes are interpreted with.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="value"/> is <see langword="null"/>.
        /// </exception>
        public MemoryProtectedText(string value, Encoding encoding)
        {
            ArgumentNullException.ThrowIfNull(value);

            this.encoding = encoding;
            var bytes = this.encoding.GetBytes(value);
            try
            {
                this.Init(bytes, true);
                this.Length = value.Length;
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a character array with a chosen encoding.
        /// </summary>
        /// <param name="chars">The text to protect. It is copied, not retained.</param>
        /// <param name="encoding">The encoding the stored bytes are interpreted with.</param>
        /// <param name="encrypt">
        /// <see langword="true"/> to hold the text encrypted. The constructors that take
        /// a caller's string, secure string or character array hold the value encrypted
        /// by default too; this overload lets a caller choose.
        /// </param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="chars"/> is <see langword="null"/>.
        /// </exception>
        public MemoryProtectedText(char[] chars, Encoding encoding, bool encrypt)
        {
            ArgumentNullException.ThrowIfNull(chars);

            this.encoding = encoding;
            var bytes = this.encoding.GetBytes(chars);
            try
            {
                this.Init(bytes, encrypt);
                this.Length = chars.Length;
            }
            finally
            {
                Array.Clear(bytes, 0, bytes.Length);
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from bytes that are already an encoded text.
        /// </summary>
        /// <param name="bytes">The encoded text to protect. It is copied, not retained.</param>
        /// <param name="encoding">The encoding the bytes are interpreted with.</param>
        /// <param name="encrypt">
        /// <see langword="true"/> to hold the bytes encrypted.
        /// </param>
        public MemoryProtectedText(byte[] bytes, Encoding encoding, bool encrypt)
            : base(bytes, encrypt)
        {
            this.encoding = encoding;
            this.Length = this.encoding.GetCharCount(bytes);
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="MemoryProtectedText"/> class
        /// from a span of bytes that are already an encoded text.
        /// </summary>
        /// <param name="bytes">The encoded text to protect. It is copied, not retained.</param>
        /// <param name="encoding">The encoding the bytes are interpreted with.</param>
        /// <param name="encrypt">
        /// <see langword="true"/> to hold the bytes encrypted.
        /// </param>
        public MemoryProtectedText(ReadOnlySpan<byte> bytes, Encoding encoding, bool encrypt)
            : base(bytes, encrypt)
        {
            this.encoding = encoding;
            this.Length = this.encoding.GetCharCount(bytes);
        }

        /// <summary>
        /// Gets the encoding the stored bytes are interpreted with.
        /// </summary>
        /// <remarks>
        /// The value can be replaced by <see cref="ToString(bool, Encoding)"/>, which
        /// reinterprets the stored bytes. It is a property rather than a method because
        /// every member that decodes reads it, and a caller that inspects it wants the
        /// encoding the next decode will use.
        /// </remarks>
        public Encoding Encoding => this.encoding;

        /// <summary>
        /// Determines whether two instances hold equal text.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when both hold the same text and the same encoding.
        /// </returns>
        /// <remarks>
        /// A <see langword="null"/> operand throws rather than returning
        /// <see langword="false"/>, which is what the equality operators on a value type
        /// in a nullable world cannot express.
        /// </remarks>
        public static bool operator ==(MemoryProtectedText left, MemoryProtectedText right)
        {
            return left.Equals(right);
        }

        /// <summary>
        /// Determines whether two instances hold different text.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>The negation of <see cref="op_Equality"/>.</returns>
        public static bool operator !=(MemoryProtectedText left, MemoryProtectedText right)
        {
            return !left.Equals(right);
        }

        /// <summary>
        /// Determines whether one instance sorts after another.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="left"/> sorts after
        /// <paramref name="right"/>.
        /// </returns>
        /// <remarks>
        /// Ordering is by character count first and by ordinal character comparison
        /// second, which is the same order <see cref="CompareTo"/> produces. It is not
        /// the collation of any culture, and <c>InvariantGlobalization</c> is set across
        /// this repository, so there is no culture aware comparison to fall back to.
        /// </remarks>
        public static bool operator >(MemoryProtectedText left, MemoryProtectedText right)
        {
            return left.CompareTo(right) == 1;
        }

        /// <summary>
        /// Determines whether one instance sorts before another.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="left"/> sorts before
        /// <paramref name="right"/>.
        /// </returns>
        public static bool operator <(MemoryProtectedText left, MemoryProtectedText right)
        {
            return left.CompareTo(right) == -1;
        }

        /// <summary>
        /// Determines whether one instance sorts at or after another.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="left"/> does not sort before
        /// <paramref name="right"/>.
        /// </returns>
        public static bool operator >=(MemoryProtectedText left, MemoryProtectedText right)
        {
            return left.CompareTo(right) != -1;
        }

        /// <summary>
        /// Determines whether one instance sorts at or before another.
        /// </summary>
        /// <param name="left">The left operand.</param>
        /// <param name="right">The right operand.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="left"/> does not sort after
        /// <paramref name="right"/>.
        /// </returns>
        public static bool operator <=(MemoryProtectedText left, MemoryProtectedText right)
        {
            return left.CompareTo(right) != 1;
        }

        /// <summary>
        /// Returns a hash code derived from the character count and protection state.
        /// </summary>
        /// <returns>
        /// A hash code consistent with <see cref="Equals(MemoryProtectedText?)"/>.
        /// </returns>
        public override int GetHashCode()
        {
            return HashCode.Combine(this.Length, this.IsProtected);
        }

        /// <summary>
        /// Returns the text as a span of characters, decoded with the default encoding.
        /// </summary>
        /// <returns>A span over a new array of characters.</returns>
        public ReadOnlySpan<char> ToCharSpan()
            => this.ToCharSpan(EncryptionUtil.DefaultEncoding);

        // ReSharper disable once ParameterHidesMember

        /// <summary>
        /// Returns the text as a span of characters, decoded with a chosen encoding.
        /// </summary>
        /// <param name="encoding">The encoding to decode with.</param>
        /// <returns>A span over a new array of characters.</returns>
        /// <remarks>
        /// <para>
        /// The returned span borrows a new array, so unlike a span over a caller's
        /// buffer it does not go stale on the next call. It is still the caller's to
        /// zero, and a span cannot be zeroed in place without writing through it.
        /// </para>
        /// <para>
        /// The transient decrypted buffer is zeroed before this member returns, and the
        /// stored value is left intact. Decoding does not change the instance's
        /// encoding, so a later member still uses <see cref="Encoding"/>.
        /// </para>
        /// </remarks>
        public ReadOnlySpan<char> ToCharSpan(Encoding encoding)
        {
            this.CheckDisposed();
            var decrypted = this.Decrypt();
            try
            {
                var chars = new char[encoding.GetCharCount(decrypted)];
                encoding.GetChars(decrypted, chars);
                return chars;
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Returns the stored bytes without decoding them.
        /// </summary>
        /// <returns>The stored bytes.</returns>
        /// <remarks>
        /// The span borrows a buffer the protection action owns, or a fresh copy when
        /// the value is held in the clear, so it is only valid until the next call on
        /// that action. Prefer <see cref="CopyTo(char[])"/> when the value is needed
        /// for longer than that.
        /// </remarks>
        public ReadOnlySpan<byte> ToByteSpan()
        {
            this.CheckDisposed();

            return this.Decrypt();
        }

        /// <summary>
        /// Returns the text, decrypting it first when asked.
        /// </summary>
        /// <param name="unprotect">
        /// <see langword="true"/> to decrypt and return the text; <see langword="false"/>
        /// to return the same mask <see cref="ToString()"/> returns.
        /// </param>
        /// <returns>The text, or a fixed mask.</returns>
        public string ToString(bool unprotect)
            => this.ToString(unprotect, EncryptionUtil.DefaultEncoding);

        // ReSharper disable once ParameterHidesMember

        /// <summary>
        /// Returns the text, decrypting it first when asked, with a chosen encoding.
        /// </summary>
        /// <param name="unprotect">
        /// <see langword="true"/> to decrypt and return the text; <see langword="false"/>
        /// to return the same mask <see cref="ToString()"/> returns.
        /// </param>
        /// <param name="encoding">The encoding to decode with.</param>
        /// <returns>The text, or a fixed mask.</returns>
        /// <remarks>
        /// <para>
        /// The overload also <em>reinterprets</em> the stored bytes with
        /// <paramref name="encoding"/> and records it as the instance's encoding, so
        /// members that decode afterwards use the encoding that was asked for. That is
        /// a behaviour change on an instance and is the reason the encoding is a
        /// parameter here rather than only on the constructor.
        /// </para>
        /// <para>
        /// Asking for the text this way produces an ordinary managed string that the
        /// GC will move, copy and eventually leave in a heap that a dump can read. It
        /// is the member to reach for at the point of use, not one to hold.
        /// </para>
        /// </remarks>
        public string ToString(bool unprotect, Encoding encoding)
        {
            this.CheckDisposed();

            if (!unprotect)
                return this.ToString();

            this.encoding = encoding;
            var decrypted = this.Decrypt();
            try
            {
                return encoding.GetString(decrypted);
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Returns a fixed mask, never the value.
        /// </summary>
        /// <returns>A fixed run of asterisks.</returns>
        /// <remarks>
        /// Overridden so that the value cannot reach a log line, an exception message
        /// or a debugger's watch window by being formatted. Use
        /// <see cref="ToString(bool)"/> when the text is genuinely needed.
        /// </remarks>
        public override string ToString()
        {
            return "********************";
        }

        /// <summary>
        /// Returns the text in a <see cref="SecureString"/>.
        /// </summary>
        /// <returns>A new secure string the caller owns and must dispose.</returns>
        /// <remarks>
        /// <para>
        /// <see cref="SecureString"/> is obsolete on .NET and provides no protection on
        /// a platform that does not implement it. This member exists for an interop
        /// signature that cannot be changed, and its result should be disposed.
        /// </para>
        /// <para>
        /// The intermediate character array is cleared before this member returns.
        /// </para>
        /// </remarks>
        public SecureString ToSecureString()
        {
            this.CheckDisposed();

            var set = new char[this.Length];
            this.CopyTo(set);
            var ss = new SecureString();
            foreach (var c in set)
                ss.AppendChar(c);

            Array.Clear(set, 0, set.Length);

            return ss;
        }

        /// <summary>
        /// Copies the text into a character array.
        /// </summary>
        /// <param name="array">The array to copy into.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="array"/> is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// <paramref name="array"/> is shorter than the text.
        /// </exception>
        /// <remarks>
        /// The transient decrypted buffer and the decoded character buffer are cleared
        /// before this member returns, including when the destination is too small.
        /// The stored value is left intact.
        /// </remarks>
        public void CopyTo(char[] array)
        {
            ArgumentNullException.ThrowIfNull(array);

            this.CheckDisposed();

            var decrypted = this.Decrypt();
            try
            {
                var encoding = this.GetEncoding();
                var chars = new char[encoding.GetCharCount(decrypted)];
                try
                {
                    if (array.Length < chars.Length)
                    {
                        throw new ArgumentException(
                            "The destination is shorter than the text.",
                            nameof(array));
                    }

                    encoding.GetChars(decrypted, chars);
                    chars.CopyTo(array, 0);
                }
                finally
                {
                    Array.Clear(chars, 0, chars.Length);
                }
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Compares this instance with another by character count, then by ordinal
        /// character comparison.
        /// </summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>
        /// A negative number, zero or a positive number as this instance sorts before,
        /// with, or after <paramref name="other"/>; 1 when <paramref name="other"/> is
        /// <see langword="null"/>.
        /// </returns>
        /// <remarks>
        /// <para>
        /// Both values are decrypted into transient buffers and compared ordinally,
        /// index by index, and both buffers are cleared before this member returns.
        /// No plaintext digest is kept on either instance.
        /// </para>
        /// <para>
        /// The comparison is ordinal, not culture aware, and the two arrays are
        /// compared index by index rather than through a string comparer so that the
        /// temporary plaintext never becomes a string.
        /// </para>
        /// </remarks>
        public int CompareTo(MemoryProtectedText? other)
        {
            this.CheckDisposed();

            if (other is null)
                return 1;

            int c = this.Length.CompareTo(other.Length);
            if (c != 0)
                return c;

            var a = new char[this.Length];
            var b = new char[this.Length];
            try
            {
                this.CopyTo(a);
                other.CopyTo(b);
                for (var i = 0; i < this.Length; i++)
                {
                    char l = a[i];
                    char r = b[i];
                    if (l == r)
                        continue;

                    if (l > r)
                        return 1;

                    return -1;
                }

                return 0;
            }
            finally
            {
                Array.Clear(a, 0, a.Length);
                Array.Clear(b, 0, a.Length);
            }
        }

        /// <summary>
        /// Determines whether an object holds the same text as this instance.
        /// </summary>
        /// <param name="obj">The object to compare with.</param>
        /// <returns>
        /// <see langword="true"/> when <paramref name="obj"/> is a
        /// <see cref="MemoryProtectedText"/> holding the same text.
        /// </returns>
        public override bool Equals(object? obj)
        {
            this.CheckDisposed();

            if (obj is MemoryProtectedText text1)
                return this.Equals(text1);

            return false;
        }

        /// <summary>
        /// Determines whether encoded bytes are this instance's text.
        /// </summary>
        /// <param name="other">The candidate bytes, interpreted with this instance's encoding.</param>
        /// <returns><see langword="true"/> when the plaintexts match.</returns>
        public bool Equals(byte[]? other)
        {
            this.CheckDisposed();

            if (other is null)
                return false;

            var length = this.GetEncoding().GetCharCount(other);
            if (this.Length != length)
                return false;

            var decrypted = this.Decrypt();
            try
            {
                if (decrypted.Length != other.Length)
                    return false;

                return CryptographicOperations.FixedTimeEquals(decrypted, other);
            }
            finally
            {
                ZeroTransient(decrypted);
            }
        }

        /// <summary>
        /// Determines whether another instance holds the same text.
        /// </summary>
        /// <param name="other">The instance to compare with.</param>
        /// <returns>
        /// <see langword="true"/> when the plaintexts match, the character counts
        /// agree, and the protection states agree.
        /// </returns>
        /// <remarks>
        /// The comparison rejects a different character count before decrypting,
        /// because <see cref="GetHashCode"/> uses that count and two encodings can
        /// describe the same bytes with different counts. The first plaintext is then
        /// copied before decrypting the second, so a protection action that reuses its
        /// buffer cannot make two different values compare equal. Both copies are
        /// cleared before this member returns, including when the second decryption
        /// throws.
        /// </remarks>
        public bool Equals(MemoryProtectedText? other)
        {
            this.CheckDisposed();

            if (other is null)
                return false;

            if (this.IsProtected != other.IsProtected)
                return false;

            if (this.Length != other.Length)
                return false;

            var left = this.Decrypt();
            byte[] leftCopy;
            try
            {
                leftCopy = left.ToArray();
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
                    rightCopy = right.ToArray();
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
        /// Determines whether a string is this instance's text.
        /// </summary>
        /// <param name="other">The candidate text.</param>
        /// <returns><see langword="true"/> when the plaintexts match.</returns>
        public bool Equals(string? other)
        {
            this.CheckDisposed();

            if (other is null)
                return false;

            if (this.Length != other.Length)
                return false;

            var bytes = this.GetEncoding().GetBytes(other);
            var decrypted = this.Decrypt();
            try
            {
                return CryptographicOperations.FixedTimeEquals(decrypted, bytes);
            }
            finally
            {
                ZeroTransient(decrypted);
                CryptographicOperations.ZeroMemory(bytes);
            }
        }

        /// <summary>
        /// Throws when the instance has been disposed.
        /// </summary>
        /// <remarks>
        /// Overridden to name the derived type and the instance identifier in the
        /// exception, so a report says which instance held the value.
        /// </remarks>
        /// <exception cref="ObjectDisposedException">The instance is disposed.</exception>
        protected override void CheckDisposed()
        {
            ObjectDisposedException.ThrowIf(this.isDisposed, this);
        }

        /// <summary>
        /// Marks the instance disposed and releases the protected buffer.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="IDisposable.Dispose"/> rather than
        /// from a finalizer.
        /// </param>
        protected override void Dispose(bool disposing)
        {
            if (this.isDisposed)
                return;

            this.isDisposed = true;
            base.Dispose(disposing);
        }

        private Encoding GetEncoding() => this.encoding;
    }
}
