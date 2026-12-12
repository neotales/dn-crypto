using System.Security.Cryptography;

namespace Neotales.Age
{

    /// <summary>
    /// The SSH public key fingerprint, in the form the age <c>ssh-ed25519</c> and
    /// <c>ssh-rsa</c> recipient stanzas carry.
    /// </summary>
    internal static class SshFingerprint
    {
        /// <summary>
        /// Computes the fingerprint of an SSH wire-format public key.
        /// </summary>
        /// <param name="wireKey">The SSH wire encoding of the public key.</param>
        /// <returns>The unpadded Base64 of the first four bytes of its SHA-256 digest.</returns>
        public static string Create(byte[] wireKey)
        {
            return AgeBase64.Encode(SHA256.HashData(wireKey).AsSpan(0, 4));
        }
    }
}
