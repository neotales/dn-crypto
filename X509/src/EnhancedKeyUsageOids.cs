namespace Neotales.Crypto.X509
{

    /// <summary>
    /// The extended key usages this package can name, as the enum a caller passes
    /// instead of an object identifier.
    /// </summary>
    /// <remarks>
    /// Each member maps to the object identifier in <see cref="Oids"/>. The enum
    /// exists so a caller can name a usage at compile time; a usage this package
    /// does not name is passed as an <see cref="System.Security.Cryptography.Oid"/>
    /// instead.
    /// </remarks>
    public enum EnhancedKeyUsageOids
    {
        /// <summary>Client authentication (1.3.6.1.5.5.7.3.2).</summary>
        ClientAuthentication,

        /// <summary>Code signing (1.3.6.1.5.5.7.3.3).</summary>
        CodeSigning,

        /// <summary>Secure email (1.3.6.1.5.5.7.3.4).</summary>
        SecureEmail,

        /// <summary>Server authentication (1.3.6.1.5.5.7.3.1).</summary>
        ServerAuthentication,

        /// <summary>Time stamping (1.3.6.1.5.5.7.3.8).</summary>
        TimestampSigning,
    }
}
