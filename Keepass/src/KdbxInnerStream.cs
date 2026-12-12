namespace Neotales.KeePass
{

    /// <summary>
    /// The KDBX inner random stream: the byte-level obfuscation applied to the
    /// unprotected fields of a KDBX 3 database, and to every protected binary in any
    /// version.
    /// </summary>
    /// <remarks>
    /// The interface is deliberately minimal. Every implementation is a stream cipher
    /// applied in place, so encryption and decryption are the same operation, and the
    /// counter position belongs to the instance rather than to the caller.
    /// </remarks>
    public interface IKdbxInnerStream : IDisposable
    {
        /// <summary>
        /// Transforms bytes in place, advancing the stream's block counter.
        /// </summary>
        /// <param name="data">
        /// The bytes to transform. Any length is accepted, including zero, and a
        /// caller that transforms one buffer in several calls gets the same result as
        /// one that transforms the concatenation.
        /// </param>
        void Transform(Span<byte> data);
    }

    /// <summary>
    /// Creates the inner random stream a KDBX header names.
    /// </summary>
    public static class KdbxInnerStream
    {
        /// <summary>
        /// Creates the inner random stream selected by <paramref name="id"/>.
        /// </summary>
        /// <param name="id">The inner random stream identifier from the inner header.</param>
        /// <param name="key">The protected stream key from the inner header.</param>
        /// <returns>
        /// The stream, which the caller is responsible for disposing. Disposing it
        /// clears the key material.
        /// </returns>
        /// <exception cref="KdbxFormatException">
        /// <paramref name="id"/> is not a value this library implements, which is
        /// <see cref="KdbxInnerRandomStreamId.Salsa20"/> or
        /// <see cref="KdbxInnerRandomStreamId.ChaCha20"/>.
        /// </exception>
        public static IKdbxInnerStream Create(KdbxInnerRandomStreamId id, ReadOnlySpan<byte> key)
        {
            return id switch
            {
                KdbxInnerRandomStreamId.Salsa20 => new KdbxSalsa20(key),
                KdbxInnerRandomStreamId.ChaCha20 => new KdbxChaCha20(key),
                _ => throw new KdbxFormatException(KdbxFailureKind.Unsupported, "Unsupported inner random stream."),
            };
        }
    }
}
