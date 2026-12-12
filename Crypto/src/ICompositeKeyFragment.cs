namespace Neotales.Crypto
{
    /// <summary>
    /// One piece of the secret material a composite key is assembled from.
    /// </summary>
    /// <remarks>
    /// A fragment owns its bytes. <see cref="ToReadOnlySpan"/> hands the caller a
    /// view rather than a copy, so the bytes are only valid until the fragment is
    /// disposed, and a caller that needs them longer must copy them.
    /// </remarks>
    public interface ICompositeKeyFragment : IDisposable
    {
        /// <summary>
        /// Gets a view over the bytes this fragment contributes.
        /// </summary>
        /// <returns>
        /// A view over the fragment's bytes, valid until the fragment is disposed.
        /// </returns>
        ReadOnlySpan<byte> ToReadOnlySpan();
    }
}
