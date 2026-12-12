namespace Neotales.Age.Tests
{

    /// <summary>
    /// Query names used to classify the age tests with xunit traits.
    /// </summary>
    /// <remarks>
    /// A test run filtered by <c>Kind=Interop</c> selects tests that measure
    /// interoperability with the reference implementation carries
    /// <see cref="Interop"/> and nothing else. A filter that matches no test exits
    /// 8 rather than passing quietly.
    /// </remarks>
    public static class AgeTestTraits
    {
        /// <summary>The trait name the generated lane filters on.</summary>
        public const string Kind = "Kind";

        /// <summary>
        /// A test that needs the reference implementation, its plugin, or a pinned
        /// vector that implementation produced. Most of these skip with a named
        /// reason when the oracle is absent, and a skip is not evidence.
        /// </summary>
        public const string Interop = "Interop";

        /// <summary>A test that needs no external tool and no fixture.</summary>
        public const string Unit = "Unit";
    }
}
