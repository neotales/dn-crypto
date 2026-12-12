namespace Neotales.KeePass
{

    /// <summary>
    /// The seam the zeroization tests observe the library's sensitive buffers
    /// through.
    /// </summary>
    /// <remarks>
    /// Every array that holds key material, a seed, a derived key or decrypted
    /// plaintext is offered here as it is created. The observer is an
    /// <see cref="AsyncLocal{T}"/>, so it is scoped to the flow that installed it and
    /// does not leak into a test running beside it.
    /// <para>
    /// This is a test seam, not a hook a consumer should reach for. The only thing
    /// that calls it is <c>KdbxFile</c> and the codecs, and it is internal.
    /// </para>
    /// </remarks>
    internal static class KdbxMemoryTestHooks
    {
        private static readonly AsyncLocal<Action<byte[]>?> observer = new();

        /// <summary>
        /// Offers a sensitive buffer to the installed observer, if there is one.
        /// </summary>
        /// <param name="buffer">
        /// The buffer. The observer holds the reference, so the array must be one the
        /// caller is going to clear and must not be replaced afterwards.
        /// </param>
        internal static void TrackSensitiveBuffer(byte[] buffer)
        {
            observer.Value?.Invoke(buffer);
        }

        /// <summary>
        /// Installs an observer for the current asynchronous flow.
        /// </summary>
        /// <param name="callback">Called once per sensitive buffer, as the buffer is created.</param>
        /// <returns>
        /// A token that restores the previous observer when disposed. Disposing it
        /// more than once is harmless.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="callback"/> is <see langword="null"/>.</exception>
        internal static IDisposable Observe(Action<byte[]> callback)
        {
            ArgumentNullException.ThrowIfNull(callback);
            var previous = observer.Value;
            observer.Value = callback;
            return new Restore(previous);
        }

        /// <summary>
        /// Puts back the observer that was installed before the one being replaced.
        /// </summary>
        private sealed class Restore : IDisposable
        {
            private readonly Action<byte[]>? previous;
            private bool disposed;

            /// <summary>
            /// Initializes a new instance of the <see cref="Restore"/> class.
            /// It is the token for one installed observer.
            /// </summary>
            /// <param name="previous">The observer to restore, or <see langword="null"/> if there was none.</param>
            public Restore(Action<byte[]>? previous)
            {
                this.previous = previous;
            }

            /// <summary>
            /// Restores the previous observer, once.
            /// </summary>
            public void Dispose()
            {
                if (this.disposed)
                {
                    return;
                }

                observer.Value = this.previous;
                this.disposed = true;
            }
        }
    }
}
