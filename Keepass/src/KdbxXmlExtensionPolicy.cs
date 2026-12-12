namespace Neotales.KeePass
{

    /// <summary>
    /// What a reader does with an element or attribute in a KDBX XML document that
    /// this library does not recognise.
    /// </summary>
    public enum KdbxXmlExtensionPolicy
    {
        /// <summary>
        /// Refuse the document. A file carrying an element this library does not
        /// understand may be carrying data whose absence would change the document,
        /// and reading it anyway is a decision a reader should make deliberately.
        /// </summary>
        Reject,

        /// <summary>
        /// Keep the element and write it back unchanged.
        /// </summary>
        /// <remarks>
        /// The extension is preserved verbatim, so a round trip does not lose it. The
        /// preserved data is not interpreted: an extension that means something to
        /// another implementation is opaque here, and this library will not claim
        /// otherwise.
        /// </remarks>
        PreserveForLosslessSave,
    }

    /// <summary>
    /// The options that govern how a KDBX XML document is read.
    /// </summary>
    public sealed class KdbxXmlReadOptions
    {
        /// <summary>
        /// Gets what to do with an element or attribute this library does not
        /// recognise. The default is <see cref="KdbxXmlExtensionPolicy.Reject"/>.
        /// </summary>
        public KdbxXmlExtensionPolicy ExtensionPolicy { get; init; } = KdbxXmlExtensionPolicy.Reject;
    }
}
