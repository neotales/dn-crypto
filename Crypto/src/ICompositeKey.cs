using System.Diagnostics.CodeAnalysis;

namespace Neotales.Crypto
{
    /// <summary>
    /// A key assembled from an ordered collection of fragments, each of which
    /// owns part of the secret material.
    /// </summary>
    /// <remarks>
    /// The order fragments are added in changes the derived key, so the order is
    /// part of the contract rather than an implementation detail. A composite key
    /// is disposable because it disposes every fragment it holds.
    /// </remarks>
    [SuppressMessage(
        "Microsoft.Naming",
        "CA1710: Identifiers should have correct suffix",
        Justification = "By Design")]
    public interface ICompositeKey : IEnumerable<ICompositeKeyFragment>, IDisposable
    {
        /// <summary>
        /// Gets the number of fragments currently held.
        /// </summary>
        int Count
        {
            get;
        }

        /// <summary>
        /// Appends a fragment to the end of the ordered collection.
        /// </summary>
        /// <param name="fragment">The fragment to append.</param>
        void Add(ICompositeKeyFragment fragment);

        /// <summary>
        /// Removes the first occurrence of a fragment from the collection.
        /// </summary>
        /// <param name="fragment">The fragment to remove.</param>
        void Remove(ICompositeKeyFragment fragment);

        /// <summary>
        /// Removes every fragment, leaving the key empty.
        /// </summary>
        void Clear();

        /// <summary>
        /// Derives the key material from the fragments in the order they were
        /// added.
        /// </summary>
        /// <returns>The derived key material, owned by the caller.</returns>
        ReadOnlySpan<byte> AssembleKey();
    }
}
