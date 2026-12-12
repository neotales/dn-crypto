using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Neotales.Crypto
{
    /// <summary>
    /// The default memory protection action: one process wide ChaCha20 key used to
    /// encrypt the buffers of <see cref="MemoryProtectedBytes"/>.
    /// </summary>
    /// <remarks>
    /// The key is generated once and shared, so two protected buffers are encrypted
    /// under the same key with independent random nonces. That is a deliberate
    /// choice for a value held briefly in a heap, and it is not a construction to
    /// use for data at rest: a caller that needs a key per value uses its own
    /// <see cref="MemoryProtectionAction"/> and calls
    /// <see cref="MemoryProtectedBytes.SetDefaultMemoryProtectionAction"/>.
    /// </remarks>
    internal static class ChaCha20Instance
    {
        private static ChaCha20? instance;

        private static byte[]? capturedKey;

        /// <summary>
        /// Creates the protection action, generating a shared key on first use.
        /// </summary>
        /// <returns>An action that encrypts and decrypts a caller-owned buffer.</returns>
        /// <remarks>
        /// <para>
        /// Each call regenerates the shared key, so an action obtained here cannot read
        /// data protected by an action obtained before
        /// <see cref="DisposeInstance"/> ran. The action ignores the state argument it
        /// is given, because the key belongs to the process and not to one instance.
        /// </para>
        /// <para>
        /// The encrypted form is a fresh 12 byte nonce followed by the ciphertext, so
        /// the same plaintext encrypts differently every time. Decrypting a payload
        /// without that nonce throws rather than producing garbage.
        /// </para>
        /// </remarks>
        public static MemoryProtectionAction Generate()
        {
            if (instance == null)
                instance = ChaCha20.Create();

            instance.GenerateKey();
            var defaultKey = instance.Key;
            capturedKey = defaultKey;

            return (bytes, state, action) =>
            {
                _ = state;
                const int nonceSize = 12;

                if (action == MemoryProtectionActionType.Decrypt)
                {
                    if (bytes.Length < nonceSize)
                    {
                        throw new CryptographicException(
                            "Protected payload is missing its nonce.");
                    }

                    var plain = new byte[bytes.Length - nonceSize];
                    bytes[nonceSize..].CopyTo(plain);
                    using var decrypt = new ChaCha20StreamCipher(defaultKey, bytes[..nonceSize]);
                    decrypt.Transform(plain);
                    return plain;
                }

                var packed = new byte[nonceSize + bytes.Length];
                RandomNumberGenerator.Fill(packed.AsSpan(0, nonceSize));
                bytes.CopyTo(packed.AsSpan(nonceSize));
                var pin = GCHandle.Alloc(packed, GCHandleType.Pinned);
                try
                {
                    using var encrypt = new ChaCha20StreamCipher(defaultKey, packed.AsSpan(0, nonceSize));
                    encrypt.Transform(packed.AsSpan(nonceSize));
                    return packed;
                }
                finally
                {
                    if (pin.IsAllocated)
                        pin.Free();
                }
            };
        }

        /// <summary>
        /// Disposes the shared ChaCha20 instance and forgets the shared key.
        /// </summary>
        /// <remarks>
        /// Called by <see cref="MemoryProtectedBytes.SetDefaultMemoryProtectionAction"/>
        /// when the action is replaced. Any value protected under the old key becomes
        /// unreadable, so this is a start-up operation and not something to call while
        /// values exist.
        /// </remarks>
        public static void DisposeInstance()
        {
            if (capturedKey is not null)
            {
                CryptographicOperations.ZeroMemory(capturedKey);
                capturedKey = null;
            }

            if (instance != null)
            {
                instance.Dispose();
                instance = null;
            }
        }
    }
}
