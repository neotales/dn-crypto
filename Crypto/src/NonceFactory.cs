using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// Creates caller-owned random nonces. Does not keep a process list.
    /// </summary>
    public static class NonceFactory
    {
        /// <summary>
        /// Does nothing.
        /// </summary>
        /// <param name="clearArray">Ignored.</param>
        /// <remarks>
        /// <para>
        /// The member is retained for source compatibility with a shape that once kept a
        /// process wide list of issued nonces so that a nonce could never repeat. This
        /// factory keeps no such list, so there is nothing to clear. A repeated nonce is
        /// the caller's problem to prevent, and a caller that cannot prevent it needs a
        /// construction that takes a counter or a random component rather than a random
        /// nonce from this factory.
        /// </para>
        /// <para>
        /// It is a defect that a member named <c>Clear</c> does nothing, and it is
        /// recorded as a ticket rather than removed here, because removing a public
        /// member is a breaking change.
        /// </para>
        /// </remarks>
        public static void Clear(bool clearArray = false)
        {
            _ = clearArray;
        }

        /// <summary>
        /// Always returns <see langword="false"/>.
        /// </summary>
        /// <param name="iv">The nonce to look for. It is not modified.</param>
        /// <returns><see langword="false"/>.</returns>
        /// <remarks>
        /// <para>
        /// The member is retained for source compatibility with a shape that once kept a
        /// process wide list of issued nonces. This factory keeps no such list, so no
        /// nonce is ever found in one and nothing is ever retired.
        /// </para>
        /// <para>
        /// The <see langword="false"/> return is not a signal that a nonce is unused: it
        /// says the question has no answer, and a caller that must know whether a nonce
        /// has been used has to track that itself.
        /// </para>
        /// </remarks>
        /// <exception cref="ArgumentNullException">
        /// <paramref name="iv"/> is <see langword="null"/>.
        /// </exception>
        public static bool Remove(byte[] iv)
        {
            ArgumentNullException.ThrowIfNull(iv);
            return false;
        }

        /// <summary>
        /// Returns a random nonce of the requested size.
        /// </summary>
        /// <param name="size">The number of bytes to return.</param>
        /// <returns>A new array of <paramref name="size"/> random bytes.</returns>
        /// <remarks>
        /// <para>
        /// The bytes come from the operating system source and the array belongs to the
        /// caller. The default of 8 bytes is a 64-bit nonce, which is the size
        /// ChaCha20 and Salsa20 use; an algorithm with a wider nonce needs a wider call.
        /// </para>
        /// <para>
        /// Randomness is not sufficient on its own for a nonce in a construction that
        /// fails catastrophically on a repeat. A caller that cannot bound how many
        /// messages it will encrypt under one key must use a construction with a counter
        /// or a random component in the nonce.
        /// </para>
        /// </remarks>
        /// <exception cref="ArgumentOutOfRangeException">
        /// <paramref name="size"/> is less than one.
        /// </exception>
        public static byte[] Generate(int size = 8)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(size, 1);

            var nonce = new byte[size];
            RandomNumberGenerator.Fill(nonce);
            return nonce;
        }
    }
}
