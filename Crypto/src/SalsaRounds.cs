namespace Neotales.Crypto
{

    /// <summary>
    /// The number of rounds a Salsa20 permutation runs.
    /// </summary>
    /// <remarks>
    /// The original Salsa20 paper specifies 20 rounds and that is the only value
    /// that is a defined algorithm. 8, 10 and 12 are the reduced round variants,
    /// which are defined for analysis and benchmarking rather than for use.
    /// </remarks>
    public enum SalsaRounds
    {
        /// <summary>8 rounds.</summary>
        Eight = 8,

        /// <summary>10 rounds.</summary>
        Ten = 10,

        /// <summary>12 rounds.</summary>
        Twelve = 12,

        /// <summary>20 rounds.</summary>
        Twenty = 20,
    }
}
