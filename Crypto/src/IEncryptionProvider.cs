namespace Neotales.Crypto
{
    /// <summary>
    /// An authenticated encryption provider that turns plaintext into a
    /// self describing ciphertext and back.
    /// </summary>
    /// <remarks>
    /// The implementation carries the key, the nonce and the authentication tag
    /// in the returned bytes, so a caller round trips a value without holding any
    /// of that state itself. Use
    /// <see cref="EncryptionExtensions.Encrypt(IEncryptionProvider, string, System.Text.Encoding?)"/>
    /// when the value is text and a base64 string is wanted.
    /// </remarks>
    public interface IEncryptionProvider
    {
        /// <summary>
        /// Encrypts an array of bytes.
        /// </summary>
        /// <param name="data">The plaintext to encrypt.</param>
        /// <returns>The ciphertext, including everything needed to decrypt it.</returns>
        byte[] Encrypt(byte[] data);

        /// <summary>
        /// Encrypts a span of bytes.
        /// </summary>
        /// <param name="data">The plaintext to encrypt.</param>
        /// <returns>
        /// The ciphertext, including everything needed to decrypt it. The span
        /// borrows a buffer the provider owns and is only valid until the next
        /// call on the same provider, so a caller that needs it longer must copy.
        /// </returns>
        ReadOnlySpan<byte> Encrypt(ReadOnlySpan<byte> data);

        /// <summary>
        /// Decrypts an array of bytes produced by <see cref="Encrypt(byte[])"/>.
        /// </summary>
        /// <param name="encryptedData">The ciphertext to decrypt.</param>
        /// <returns>The plaintext.</returns>
        byte[] Decrypt(byte[] encryptedData);

        /// <summary>
        /// Decrypts a span of bytes produced by <see cref="Encrypt(ReadOnlySpan{byte})"/>.
        /// </summary>
        /// <param name="data">The ciphertext to decrypt.</param>
        /// <returns>
        /// The plaintext. The span borrows a buffer the provider owns and is only
        /// valid until the next call on the same provider, so a caller that needs
        /// it longer must copy.
        /// </returns>
        ReadOnlySpan<byte> Decrypt(ReadOnlySpan<byte> data);
    }
}
