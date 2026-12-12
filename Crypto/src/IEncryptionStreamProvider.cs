namespace Neotales.Crypto
{

    /// <summary>
    /// A provider that encrypts and decrypts whole streams rather than one buffer
    /// at a time.
    /// </summary>
    /// <remarks>
    /// Each member comes in two shapes: one that writes into a stream the caller
    /// owns, and one that returns a stream the caller disposes. The second is
    /// shorthand for a <see cref="System.Security.Cryptography.CryptoStream"/> over the input, so the lifetime of
    /// the returned stream is the caller's to manage.
    /// </remarks>
    public interface IEncryptionStreamProvider
    {
        /// <summary>
        /// Encrypts a stream into another stream.
        /// </summary>
        /// <param name="input">The stream to read the plaintext from.</param>
        /// <param name="output">The stream to write the ciphertext to.</param>
        void Encrypt(Stream input, Stream output);

        /// <summary>
        /// Encrypts a stream and returns a stream over the ciphertext.
        /// </summary>
        /// <param name="input">The stream to read the plaintext from.</param>
        /// <returns>A stream the caller disposes.</returns>
        Stream Encrypt(Stream input);

        /// <summary>
        /// Decrypts a stream into another stream.
        /// </summary>
        /// <param name="input">The stream to read the ciphertext from.</param>
        /// <param name="output">The stream to write the plaintext to.</param>
        void Decrypt(Stream input, Stream output);

        /// <summary>
        /// Decrypts a stream and returns a stream over the plaintext.
        /// </summary>
        /// <param name="input">The stream to read the ciphertext from.</param>
        /// <returns>A stream the caller disposes.</returns>
        Stream Decrypt(Stream input);
    }
}
