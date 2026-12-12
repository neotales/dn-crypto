namespace Neotales.KeePass.Tests
{

    /// <summary>
    /// Query names used to classify the KeePass tests with xunit traits.
    /// </summary>
    /// <remarks>
    /// The values are named constants rather than literals because the group's
    /// interoperability lane filters on <c>--filter-trait Kind=Interop</c>, and a
    /// filter that matches no test does not quietly pass: the runner exits 8 and
    /// prints a page about its own exit codes. A gate checks that this lane has
    /// at least one test carrying the trait before the group is activated.
    /// </remarks>
    public static class KeePassTestTraits
    {
        /// <summary>The trait name the group workflow filters on.</summary>
        public const string Kind = "Kind";

        /// <summary>
        /// A test that needs no reference tool, no network and no daemon, and runs
        /// everywhere.
        /// </summary>
        public const string Unit = "Unit";

        /// <summary>
        /// A test that reads a database written by another implementation, from a
        /// fixture committed to this repository.
        /// </summary>
        public const string Fixture = "Fixture";

        /// <summary>
        /// A test that drives the library through the reference tool, and therefore
        /// needs <c>keepassxc-cli</c> on PATH. Only the group's interoperability
        /// pipeline installs it; everywhere else these tests skip with that named
        /// reason.
        /// </summary>
        public const string Interop = "Interop";
    }
}
