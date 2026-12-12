namespace Neotales.KeePass
{

    /// <summary>
    /// How an entry path is split and how two paths are compared.
    /// </summary>
    /// <remarks>
    /// A path is the caller-facing name of an entry: group segments separated by a
    /// delimiter, then the entry title. KeePass itself matches group names without
    /// regard to case, and the default here does the same.
    /// </remarks>
    public sealed class KeePassPathOptions
    {
        /// <summary>
        /// Gets the options a database uses when a caller names none:
        /// <c>/</c> as the delimiter and <see cref="StringComparison.OrdinalIgnoreCase"/>
        /// as the comparison.
        /// </summary>
        public static KeePassPathOptions Default { get; } = new();

        /// <summary>
        /// Gets the character that separates group segments. The default is <c>/</c>.
        /// </summary>
        public char Delimiter { get; init; } = '/';

        /// <summary>
        /// Gets how two path segments are compared.
        /// </summary>
        /// <remarks>
        /// Only <see cref="StringComparison.Ordinal"/> and
        /// <see cref="StringComparison.OrdinalIgnoreCase"/> are accepted. A
        /// culture-sensitive comparison is refused because two culture-sensitive
        /// comparisons of the same group name can disagree under a different
        /// culture, and a secrets store must not depend on the locale of the machine
        /// reading it.
        /// </remarks>
        public StringComparison Comparison { get; init; } = StringComparison.OrdinalIgnoreCase;

        /// <summary>
        /// Refuses a delimiter or a comparison this library will not use.
        /// </summary>
        /// <exception cref="ArgumentOutOfRangeException">
        /// The delimiter is <c>\0</c>, or the comparison is neither ordinal nor
        /// ordinal-ignore-case.
        /// </exception>
        internal void Validate()
        {
            if (this.Delimiter == '\0' ||
                (this.Comparison != StringComparison.Ordinal &&
                 this.Comparison != StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentOutOfRangeException(nameof(KeePassPathOptions));
            }
        }
    }
}
