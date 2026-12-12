namespace Neotales.Age
{

    /// <summary>
    /// Defines a recipient that supplies encryption labels while wrapping a file key.
    /// </summary>
    /// <remarks>
    /// The labels returned by every recipient must match during encryption. An empty
    /// label list is the default for recipients that do not need additional policy.
    /// <example>
    /// <code lang="csharp">
    /// var stanzas = recipient.WrapWithLabels(fileKey, out var labels);
    /// Console.WriteLine(labels.Count);
    /// </code>
    /// </example>
    /// </remarks>
    public interface IAgeRecipientWithLabels
    {
        /// <summary>
        /// Wraps a file key and returns the recipient stanzas and their labels.
        /// </summary>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <param name="labels">The labels associated with the returned stanzas.</param>
        /// <returns>The recipient stanzas.</returns>
        IReadOnlyList<Stanza> WrapWithLabels(
            byte[] fileKey,
            out IReadOnlyList<string> labels);
    }
}
