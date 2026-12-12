namespace Neotales.Crypto
{

    /// <summary>
    /// Identifies a supported key derivation algorithm.
    /// </summary>
    public enum KeyDerivationAlgorithm
    {
        /// <summary>
        /// No algorithm was selected.
        /// </summary>
        None = 0,

        /// <summary>
        /// RFC 9106 Argon2id.
        /// </summary>
        Argon2id = 1,

        /// <summary>
        /// RFC 7914 scrypt.
        /// </summary>
        Scrypt = 2,

        /// <summary>
        /// OpenSSH's bcrypt password-based key derivation function.
        /// </summary>
        OpenSshBcryptPbkdf = 3,
    }
}
