namespace Neotales.Crypto
{

    /// <summary>
    /// An unsigned random source, for a caller that wants a uniform draw over a
    /// primitive integer type.
    /// </summary>
    /// <remarks>
    /// The interface is marked not CLS compliant because its members return
    /// <see cref="ulong"/>, which no other CLS compliant language can consume. It is
    /// kept separate from <see cref="ICsrng"/> for that reason: adding a non CLS
    /// member to that interface would make every implementer non CLS compliant.
    /// </remarks>
    public interface IUnsignedCsrng
    {
        /// <summary>
        /// Returns a random unsigned 16-bit value.
        /// </summary>
        /// <returns>A value in the range 0 to 65535.</returns>
        ushort NextUInt16();

        /// <summary>
        /// Returns a random unsigned 32-bit value.
        /// </summary>
        /// <returns>A value in the range 0 to 4294967295.</returns>
        uint NextUInt32();

        /// <summary>
        /// Returns a random unsigned 64-bit value.
        /// </summary>
        /// <returns>A value in the range 0 to 18446744073709551615.</returns>
        long NextUInt64();
    }
}
