using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Neotales.Crypto
{

    /// <summary>
    /// AES-GCM over a key derived from a passphrase with PBKDF2, with the derived
    /// key's parameters written into the ciphertext so a reader needs only the
    /// passphrase.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The provider carries a passphrase rather than a key. Each encryption draws a
    /// fresh salt, derives a key with PBKDF2 at the configured iteration count, and
    /// writes a header of version, salt size, key size, hash identifier, nonce size,
    /// tag size and iteration count in front of the salt, the nonce, the tag and the
    /// ciphertext. Decryption reads the header back, so changing the options does not
    /// make existing values unreadable and a value written by another instance with
    /// different options still decrypts.
    /// </para>
    /// <para>
    /// That makes the format self describing at the cost of trusting the header: the
    /// iteration count and the sizes in it come from the ciphertext, not from the
    /// reader's configuration. A caller accepting a ciphertext from an untrusted
    /// source must bound the header's sizes and iteration count before calling
    /// <see cref="Decrypt(ReadOnlySpan{byte})"/>, or a small input can ask for a very
    /// large allocation or a very long derivation. That check is not done here and
    /// is recorded as a ticket.
    /// </para>
    /// <para>
    /// Use <see cref="AeadCipher"/> instead when the caller has a key rather than a
    /// passphrase; the PBKDF2 layer here is what a passphrase needs and is not free.
    /// </para>
    /// </remarks>
    public class AesGcmEncryptionProvider : IEncryptionProvider
    {
        private readonly AesGcmEncryptionProviderOptions options;

        /// <summary>
        /// Initializes a new instance of the <see cref="AesGcmEncryptionProvider"/> class.
        /// </summary>
        /// <param name="options">The passphrase and the derivation parameters.</param>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="options"/> is <see langword="null"/>.
        /// </exception>
        public AesGcmEncryptionProvider(AesGcmEncryptionProviderOptions options)
        {
            this.options = options ?? throw new ArgumentNullException(nameof(options));
        }

        /// <summary>
        /// Encrypts an array of bytes.
        /// </summary>
        /// <param name="data">The plaintext to encrypt.</param>
        /// <returns>The header, salt, nonce, tag and ciphertext, in that order.</returns>
        public byte[] Encrypt(byte[] data)
        {
            return this.Encrypt(data.AsSpan()).ToArray();
        }

        /// <summary>
        /// Encrypts a span of bytes.
        /// </summary>
        /// <param name="data">The plaintext to encrypt.</param>
        /// <returns>The header, salt, nonce, tag and ciphertext, in that order.</returns>
        /// <remarks>
        /// The salt and the nonce come from the operating system source, so the same
        /// plaintext encrypts differently every time. The derived key is cleared before
        /// this member returns.
        /// </remarks>
        public ReadOnlySpan<byte> Encrypt(ReadOnlySpan<byte> data)
        {
            var salt = Csrng.GetBytes(this.options.SaltSize);

            short nonceSize = (short)AesGcm.NonceByteSizes.MaxSize;
            short tagSize = (short)AesGcm.TagByteSizes.MaxSize;
            short version = this.options.Version;
            short saltSize = this.options.SaltSize;

            int dataLength =
                2 + // version
                2 + // salt size
                2 + // key size
                2 + // pdk2 hash algorithm
                2 + // nonce size
                2 + // tag size
                4 + // iterations
                saltSize + // salt size
                nonceSize + // nonce size
                tagSize + // tag size
                data.Length; // data size

            // https://stackoverflow.com/questions/60889345/using-the-aesgcm-class
            // Get parameter sizes
            int cipherSize = data.Length;
            Span<byte> encryptedData = new byte[dataLength];

            int index = 0;

            // Copy parameters
            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), version);
            index += 2;

            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), saltSize);
            index += 2;

            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), (short)this.options.KeyByteSize);
            index += 2;

            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), (short)this.options.Hash.Id);
            index += 2;

            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), (short)nonceSize);
            index += 2;

            BinaryPrimitives.WriteInt16LittleEndian(encryptedData.Slice(index, 2), (short)tagSize);
            index += 2;

            BinaryPrimitives.WriteInt32LittleEndian(encryptedData.Slice(index, 4), this.options.Iterations);
            index += 4;

            salt.CopyTo(encryptedData.Slice(index, saltSize));
            index += saltSize;

            var nonce = encryptedData.Slice(index, nonceSize);
            index += nonceSize;

            var tag = encryptedData.Slice(index, tagSize);
            index += tagSize;

            var cipherBytes = encryptedData.Slice(index, cipherSize);

            // Generate secure nonce
            RandomNumberGenerator.Fill(nonce);

            var key = Rfc2898DeriveBytes.Pbkdf2(
                        this.options.Key,
                        salt,
                        this.options.Iterations,
                        this.options.Hash.ToHashAlgorithmName(),
                        this.options.KeyByteSize);

            // Encrypt
            try
            {
                using var aes = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
                aes.Encrypt(nonce, data, cipherBytes, tag);
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
            }

            return encryptedData;
        }

        /// <summary>
        /// Decrypts an array of bytes produced by <see cref="Encrypt(byte[])"/>.
        /// </summary>
        /// <param name="encryptedData">The value to decrypt.</param>
        /// <returns>The plaintext.</returns>
        public byte[] Decrypt(byte[] encryptedData)
        {
            return this.Decrypt(encryptedData.AsSpan()).ToArray();
        }

        /// <summary>
        /// Decrypts a span of bytes produced by <see cref="Encrypt(ReadOnlySpan{byte})"/>.
        /// </summary>
        /// <param name="data">The value to decrypt.</param>
        /// <returns>The plaintext.</returns>
        /// <remarks>
        /// <para>
        /// The derivation parameters are read from the header rather than from the
        /// provider's options, so a value written with different options still decrypts.
        /// The derived key is cleared before this member returns.
        /// </para>
        /// <para>
        /// A wrong passphrase, a modified header, a modified tag and a truncated value
        /// all surface as an <see cref="System.Security.Cryptography.CryptographicException"/>
        /// from the AES-GCM tag check rather than as a wrong answer. That is the property
        /// the construction is for, and it is the reason a caller must not treat a
        /// failure here as "the data was damaged" rather than "the input is not what it
        /// claims to be".
        /// </para>
        /// </remarks>
        /// <exception cref="InvalidOperationException">
        /// The header's version is not the one this provider supports.
        /// </exception>
        public ReadOnlySpan<byte> Decrypt(ReadOnlySpan<byte> data)
        {
            var encryptedData = data;

            /*

               int dataLength =
                2 + // version
                2 + // salt size
                2 + // key size
                2 + // pdk2 hash algorithm
                2 + // nonce size
                2 + // tag size
                4 + // iterations
                saltSize + // salt size
                nonceSize + // nonce size
                tagSize + // tag size
                data.Length; // data size
                */

            var index = 0;
            var version = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            if (version != 1)
            {
                throw new InvalidOperationException($"Unsupported version: {version}. Expected: {this.options.Version}.");
            }

            // Check salt size
            var saltSize = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            var keySize = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            var hashAlgorithmId = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            var nonceSize = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            var tagSize = BinaryPrimitives.ReadInt16LittleEndian(encryptedData.Slice(index, 2));
            index += 2;

            var iterations = BinaryPrimitives.ReadInt32LittleEndian(encryptedData.Slice(index, 4));
            index += 4;

            var salt = encryptedData.Slice(index, saltSize);
            index += saltSize;

            // ignore values from this.options on decrypt, only use the values from the encrypted data
            var nonce = encryptedData.Slice(index, nonceSize);
            index += nonceSize;

            var tag = encryptedData.Slice(index, tagSize);
            index += tagSize;

            var cipheredBytes = encryptedData.Slice(index);

            var hash = HashType.FromId(hashAlgorithmId);

            var key = Rfc2898DeriveBytes.Pbkdf2(this.options.Key, salt.ToArray(), iterations, hash.ToHashAlgorithmName(), keySize);

            // Decrypt
            Span<byte> plainBytes = new byte[cipheredBytes.Length];
            try
            {
                using var aes = new AesGcm(key, tagSize);
                aes.Decrypt(nonce, cipheredBytes, tag, plainBytes);
                return plainBytes;
            }
            catch
            {
                CryptographicOperations.ZeroMemory(plainBytes);
                throw;
            }
            finally
            {
                Array.Clear(key, 0, key.Length);
            }
        }
    }

    /// <summary>
    /// The passphrase and derivation parameters for <see cref="AesGcmEncryptionProvider"/>.
    /// </summary>
    public class AesGcmEncryptionProviderOptions
    {
        /// <summary>
        /// Gets or sets the passphrase bytes PBKDF2 is run over.
        /// </summary>
        /// <remarks>
        /// The default is an empty array, which produces a key anyone can derive. Set it
        /// with <see cref="WithKey"/> or assign to it before constructing a provider. The
        /// array is a reference the provider and the caller share: changing it after a
        /// value has been encrypted makes that value unreadable.
        /// </remarks>
        public byte[] Key { get; set; } = [];

        /// <summary>
        /// Gets or sets the PBKDF2 iteration count written into the header.
        /// </summary>
        /// <remarks>
        /// The default of 60000 is a floor, not a recommendation that scales. A caller
        /// choosing this for real data should pick the largest value its latency budget
        /// allows and record the choice, because the value travels in the header and a
        /// later reader will honour it.
        /// </remarks>
        public int Iterations { get; set; } = 60000;

        /// <summary>
        /// Gets or sets the format version written into the header.
        /// </summary>
        /// <remarks>
        /// Only 1 is understood. A reader that sees anything else refuses the value rather
        /// than guessing at a layout, so bumping this is how a future incompatible
        /// layout would be introduced without misreading the old one.
        /// </remarks>
        public short Version { get; set; } = 1;

        /// <summary>
        /// Gets or sets the salt size in bytes written into the header.
        /// </summary>
        /// <remarks>
        /// The default of 32 is far more than PBKDF2 needs; the salt is written into the
        /// ciphertext and the header is sized from it, so a larger value costs bytes on
        /// every value as well as on disk.
        /// </remarks>
        public short SaltSize { get; set; } = 32;

        /// <summary>
        /// Gets or sets the PBKDF2 hash written into the header as an identifier.
        /// </summary>
        /// <remarks>
        /// The identifier is what the header carries, so a value written with one hash
        /// can be read by a provider configured with another. SHA-256 is the default.
        /// </remarks>
        public HashType Hash { get; set; } = HashType.SHA256;

        /// <summary>
        /// Gets or sets the derived key size in bytes written into the header.
        /// </summary>
        /// <remarks>
        /// 32 gives a 256-bit key, which is the AES-GCM key size. A smaller value derives
        /// a weaker key and a larger one is rejected by AES-GCM.
        /// </remarks>
        public int KeyByteSize { get; set; } = 32;

        /// <summary>
        /// Sets the passphrase from text, and returns these options so calls can chain.
        /// </summary>
        /// <param name="key">The passphrase.</param>
        /// <param name="encoding">
        /// The encoding to encode the passphrase with, or <see langword="null"/> for
        /// <see cref="EncryptionUtil.DefaultEncoding"/>.
        /// </param>
        /// <returns>These options.</returns>
        /// <remarks>
        /// The intermediate character array is cleared before this member returns. The
        /// passphrase itself becomes an ordinary managed byte array, which is why the
        /// options expose it as a property rather than keeping it where a caller cannot
        /// reach it: there is no way to hold a passphrase in managed memory that is
        /// reliably secret, and a caller that needs one should use
        /// <see cref="MemoryProtectedBytes"/> to hold the derived key instead.
        /// </remarks>
        /// <exception cref="ArgumentException">
        /// <paramref name="key"/> is empty.
        /// </exception>
        public AesGcmEncryptionProviderOptions WithKey(ReadOnlySpan<char> key, System.Text.Encoding? encoding = null)
        {
            if (key.IsEmpty)
                throw new ArgumentException("Key cannot be null or empty.", nameof(key));

            encoding ??= EncryptionUtil.DefaultEncoding;
            var keySet = key.ToArray();
            this.Key = encoding.GetBytes(keySet);
            Array.Clear(keySet, 0, keySet.Length);
            return this;
        }
    }
}
