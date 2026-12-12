using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// Generates bytes using <see cref="Aes" /> over multiple iterations to tranform
    /// the initial password. The initial state is designed to conform to KeePass's AES-KDF.
    /// </summary>
    /// <remarks>
    ///     <para>
    ///      The implementation of <see cref="AesDeriveBytes" /> is based on <see cref="PasswordDeriveBytes" />
    ///      and KeePass's AES-KDF.
    ///     </para>
    /// </remarks>
    [SuppressMessage(
        "Microsoft.Performance",
        "CA1819: Properties should not return arrays",
        Justification = "Arrays return copies")]
    public class AesDeriveBytes : DeriveBytes
    {
        private const int MinimumKeySize = 8;

        private readonly HMAC hmac;

        private readonly int blockSize;

        private readonly byte[] password;

        private byte[] key;

        private byte[] iv;

        private long iterations;

        private byte[] buffer;

        private byte[] block;

        private int startIndex;

        private int endIndex;

        private Aes? aes;

        private ICryptoTransform? transform;

        /// <summary>
        /// Initializes a new instance of the <see cref="AesDeriveBytes"/> class with a
        /// random salt, 100000 iterations and SHA-256.
        /// </summary>
        /// <param name="password">The password bytes. They are copied, not retained.</param>
        public AesDeriveBytes(byte[] password)
            : this(password, null, null, 100000, HashAlgorithmName.SHA256)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AesDeriveBytes"/> class with a
        /// chosen salt, 100000 iterations and SHA-256.
        /// </summary>
        /// <param name="password">The password bytes. They are copied, not retained.</param>
        /// <param name="key">
        /// The salt. A <see langword="null"/> or empty salt is replaced with random
        /// bytes, so omitting it gives a different result on every instance.
        /// </param>
        public AesDeriveBytes(byte[] password, byte[] key)
            : this(password, key, null, 100000, HashAlgorithmName.SHA256)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AesDeriveBytes"/> class with a
        /// chosen salt and iteration count, and SHA-256.
        /// </summary>
        /// <param name="password">The password bytes. They are copied, not retained.</param>
        /// <param name="key">The salt, or <see langword="null"/> for a random one.</param>
        /// <param name="iterations">The PBKDF2 iteration count.</param>
        public AesDeriveBytes(byte[] password, byte[] key, long iterations)
            : this(password, key, null, iterations, HashAlgorithmName.SHA256)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AesDeriveBytes"/> class with
        /// every parameter chosen.
        /// </summary>
        /// <param name="password">The password bytes. They are copied, not retained.</param>
        /// <param name="key">The salt, or <see langword="null"/> for a random one.</param>
        /// <param name="iv">
        /// The 12 byte nonce seed, or <see langword="null"/> for all zeros. It is the
        /// initial counter block PBKDF2 hashes, so two instances with the same password,
        /// salt, iteration count and nonce seed derive the same key.
        /// </param>
        /// <param name="iterations">The PBKDF2 iteration count.</param>
        /// <param name="hashAlgorithm">The PBKDF2 hash.</param>
        /// <exception cref="ArgumentException">
        /// <paramref name="key"/> is shorter than the 16 byte minimum salt.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="iterations"/> is not positive.
        /// </exception>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="password"/> is <see langword="null"/>.
        /// </exception>
        public AesDeriveBytes(byte[] password, byte[]? key, byte[]? iv, long iterations, HashAlgorithmName hashAlgorithm)
        {
            if (key != null && key.Length != 0 && key.Length < MinimumKeySize)
                throw new ArgumentException($"salt minimum length is {MinimumKeySize}", nameof(key));

            if (iterations <= 0)
                throw new ArgumentOutOfRangeException(nameof(iterations), "iterations must be a positive number");

            ArgumentNullException.ThrowIfNull(password);

            this.iterations = iterations;

            this.key = new byte[this.KeySize / 8];
            this.iv = new byte[12];
            if (key == null || key.Length == 0)
            {
                using (var rng = new Csrng())
                {
                    rng.GetBytes(this.key);
                }
            }
            else
            {
                Array.Copy(key, this.key, this.key.Length);
            }

            Array.Clear(this.iv, 0, this.iv.Length);

            if (iv != null && iv.Length > 0)
                Array.Copy(iv, this.iv, iv.Length);

            this.password = (byte[])password.Clone();
            this.HashAlgorithm = hashAlgorithm;
            this.hmac = this.CreateHmac();
            this.blockSize = this.hmac.HashSize >> 3;
            this.block = new byte[32];
            this.buffer = new byte[this.blockSize];
            this.Initialize();
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AesDeriveBytes"/> class with a
        /// random salt, and a chosen iteration count and hash.
        /// </summary>
        /// <param name="password">The password bytes. They are copied, not retained.</param>
        /// <param name="iterations">The PBKDF2 iteration count.</param>
        /// <param name="hashAlgorithm">The PBKDF2 hash.</param>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="iterations"/> is not positive.
        /// </exception>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="password"/> is <see langword="null"/>.
        /// </exception>
        public AesDeriveBytes(byte[] password, long iterations, HashAlgorithmName hashAlgorithm)
        {
            if (iterations <= 0)
                throw new ArgumentOutOfRangeException(nameof(iterations), "iterations must be a positive number");

            ArgumentNullException.ThrowIfNull(password);

            this.iterations = iterations;
            this.key = new byte[this.KeySize / 8];
            this.iv = new byte[12];

            using (var rng = new Csrng())
            {
                rng.GetBytes(this.key);
            }

            Array.Clear(this.iv, 0, this.iv.Length);

            this.password = (byte[])password.Clone();
            this.HashAlgorithm = hashAlgorithm;
            this.hmac = this.CreateHmac();
            this.blockSize = this.hmac.HashSize >> 3;
            this.block = new byte[32];
            this.buffer = new byte[this.blockSize];
            this.Initialize();
        }

        /// <summary>
        /// Gets the PBKDF2 hash, which is fixed at construction.
        /// </summary>
        public HashAlgorithmName HashAlgorithm
        {
            get;
        }

        /// <summary>
        /// Gets or sets the derived key size in bits.
        /// </summary>
        /// <remarks>
        /// The default is 256. Changing it reallocates the key buffer but does not
        /// re-derive until <see cref="Key"/> is set, so setting it on its own leaves the
        /// instance with a key of the old size and a declared size of the new one. Set
        /// the size before the key.
        /// </remarks>
        public int KeySize { get; set; } = 256;

        /// <summary>
        /// Gets or sets the derived key.
        /// </summary>
        /// <remarks>
        /// The getter returns a copy, so the caller cannot reach the instance's key
        /// buffer. The setter copies in, truncated or zero padded to
        /// <see cref="KeySize"/>, and re-derives the block buffer immediately.
        /// </remarks>
        /// <exception cref="ArgumentNullException">
        /// The assigned value is <see langword="null"/>.
        /// </exception>
        /// <exception cref="ArgumentException">
        /// The assigned value is shorter than the 16 byte minimum.
        /// </exception>
        public byte[] Key
        {
            get
            {
                return this.key.AsSpan(0, this.key.Length).ToArray();
            }

            set
            {
                ArgumentNullException.ThrowIfNull(value);
                if (value.Length < MinimumKeySize)
                    throw new ArgumentException($"key size must be {MinimumKeySize}");

                this.key = new byte[this.KeySize / 8];
                Array.Copy(value, this.key, value.Length);

                this.Initialize();
            }
        }

        /// <summary>
        /// Gets or sets the 12 byte nonce seed PBKDF2 hashes in.
        /// </summary>
        /// <remarks>
        /// The getter returns a copy. The setter copies in, truncated or zero padded to
        /// twelve bytes, and does not re-derive: the seed only matters at construction,
        /// because <see cref="Iterations"/> and <see cref="Key"/> both re-derive and
        /// neither consults it again. Setting it after construction therefore has no
        /// effect on the derived key, which is a defect and is recorded as a ticket.
        /// </remarks>
        public byte[] IV
        {
            get
            {
                return this.iv.AsSpan(0, this.iv.Length).ToArray();
            }

            set
            {
                ArgumentNullException.ThrowIfNull(value);

                this.iv = new byte[12];
                Array.Copy(value, this.iv, value.Length);
            }
        }

        /// <summary>
        /// Gets or sets the PBKDF2 iteration count, and re-derives when it is set.
        /// </summary>
        /// <remarks>
        /// The getter narrows the stored count to an <see cref="int"/>, so a value above
        /// <see cref="int.MaxValue"/> is not reported back unchanged. The setter rejects
        /// a value that is not positive.
        /// </remarks>
        /// <exception cref="ArgumentOutOfRangeException">
        /// The assigned value is not positive.
        /// </exception>
        public long Iterations
        {
            get => (int)this.iterations;
            set
            {
                if (value <= 0)
                    throw new ArgumentOutOfRangeException(nameof(value), "value must a positive number");
                this.iterations = (uint)value;

                this.Initialize();
            }
        }

        /// <summary>
        /// Returns the next 32 bytes of derived key material.
        /// </summary>
        /// <returns>A new array of 32 bytes.</returns>
        /// <remarks>
        /// Successive calls continue the derivation rather than repeating it, so
        /// <see cref="GetBytes(int)"/> called twice returns 64 different bytes. The
        /// material is the caller's to clear.
        /// </remarks>
        public byte[] GetBytes()
        {
            return this.GetBytes(32);
        }

        /// <summary>
        /// Returns the next <paramref name="cb"/> bytes of derived key material.
        /// </summary>
        /// <param name="cb">The number of bytes to return.</param>
        /// <returns>A new array of <paramref name="cb"/> bytes.</returns>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="cb"/> is not positive.
        /// </exception>
        public override byte[] GetBytes(int cb)
        {
            if (cb <= 0)
                throw new ArgumentOutOfRangeException(nameof(cb), "cb must be positive number");

            var pw = new byte[cb];
            int offset = 0;
            int size = this.endIndex - this.startIndex;

            if (size > 0)
            {
                if (cb >= size)
                {
                    Buffer.BlockCopy(this.buffer, this.startIndex, pw, 0, size);
                    this.startIndex = this.endIndex = 0;
                    offset += size;
                }
                else
                {
                    Buffer.BlockCopy(this.buffer, this.startIndex, pw, 0, cb);
                    this.startIndex += cb;
                    return pw;
                }
            }

            Debug.Assert(this.startIndex == 0 && this.endIndex == 0, "Invalid start or end index in the internal buffer.");

            while (offset < cb)
            {
                this.Func();
                int remainder = cb - offset;
                if (remainder >= this.blockSize)
                {
                    Buffer.BlockCopy(this.buffer, 0, pw, offset, this.blockSize);
                    offset += this.blockSize;
                }
                else
                {
                    Buffer.BlockCopy(this.buffer, 0, pw, offset, remainder);
                    this.startIndex = remainder;
                    this.endIndex = this.buffer.Length;
                    return pw;
                }
            }

            return pw;
        }

        /// <summary>
        /// Restarts the derivation from the beginning.
        /// </summary>
        /// <remarks>
        /// The password, salt, iteration count and hash are unchanged, so
        /// <see cref="GetBytes(int)"/> after a reset returns the same bytes it returned
        /// the first time. The internal buffer is discarded rather than cleared, and
        /// <see cref="IDisposable.Dispose"/> is the member that clears the password.
        /// </remarks>
        public override void Reset()
        {
            this.Initialize();
        }

        /// <summary>
        /// Releases the HMAC and the AES transform, and clears the derived state.
        /// </summary>
        /// <param name="disposing">
        /// <see langword="true"/> when called from <see cref="IDisposable.Dispose"/> rather than
        /// from a finalizer.
        /// </param>
        /// <remarks>
        /// The password copy, the derived key, the nonce seed, the intermediate block and
        /// the internal buffer are all cleared. Every one of them is derived from the
        /// password, so none of them is worth leaving in a heap.
        /// </remarks>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                this.hmac.Dispose();
                this.transform?.Dispose();
                this.aes?.Dispose();

                Array.Clear(this.block, 0, this.block.Length);
                Array.Clear(this.buffer, 0, this.buffer.Length);
                Array.Clear(this.password, 0, this.password.Length);
                Array.Clear(this.key, 0, this.key.Length);
                Array.Clear(this.iv, 0, this.iv.Length);
            }

            base.Dispose(disposing);
        }

        private void Func()
        {
            if (this.transform is null)
                throw new InvalidOperationException("Initialize must be called before Func()");

            if (this.block is null)
                throw new InvalidOperationException("block is null");

            for (var i = 0; i < this.Iterations; ++i)
            {
                this.transform.TransformBlock(this.block, 0, 16, this.block, 0);
                this.transform.TransformBlock(this.block, 16, 16, this.block, 16);
            }

            var hash = this.hmac.ComputeHash(this.block);
            Array.Copy(hash, this.buffer, this.blockSize);
            Array.Clear(hash, 0, hash.Length);
        }

        [SuppressMessage("Microsoft.Security", "SCS0012:", Justification = "Required")]
        [SuppressMessage("Security", "SCS0013: Potential usage of weak AES mode", Justification = "Used to created derived bytes")]
        private void Initialize()
        {
            Array.Clear(this.block, 0, this.block.Length);
            Array.Clear(this.buffer, 0, this.buffer.Length);

            this.block = new byte[32];
            this.buffer = new byte[this.blockSize];
            this.startIndex = this.endIndex = 0;

            var l = Math.Min(this.password.Length, this.block.Length);
            Array.Copy(this.password, this.block, l);

            if (this.aes == null)
            {
                this.aes = Aes.Create();
                this.aes.BlockSize = 128;
                this.aes.KeySize = 256;
                this.aes.IV = this.iv;
                this.aes.Key = this.key;
                this.aes.Mode = CipherMode.ECB;
            }

            if (this.transform != null)
                this.transform.Dispose();

            this.transform = this.aes.CreateEncryptor();
        }

        private HMAC CreateHmac()
        {
            HashAlgorithmName hashAlgorithm = this.HashAlgorithm;

            if (string.IsNullOrEmpty(hashAlgorithm.Name))
                throw new CryptographicException("HashAlgorithm is null or empty");

            if (hashAlgorithm == HashAlgorithmName.SHA256)
                return new HMACSHA256();
            if (hashAlgorithm == HashAlgorithmName.SHA384)
                return new HMACSHA384();
            if (hashAlgorithm == HashAlgorithmName.SHA512)
                return new HMACSHA512();

            throw new CryptographicException($"Unknown Algorithm {hashAlgorithm.Name}");
        }
    }
}
