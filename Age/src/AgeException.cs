namespace Neotales.Age
{

    /// <summary>
    /// Represents an error raised while processing an age file.
    /// </summary>
    /// <remarks>
    /// <example>
    /// <code lang="csharp">
    /// try
    /// {
    ///     AgeFile.Decrypt(Stream.Null, Stream.Null, []);
    /// }
    /// catch (AgeException ex)
    /// {
    ///     Console.WriteLine(ex.Message);
    /// }
    /// </code>
    /// </example>
    /// </remarks>
    public class AgeException : Exception
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgeException"/> class.
        /// </summary>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var exception = new AgeException();
        /// Console.WriteLine(exception.Message);
        /// </code>
        /// </example>
        /// </remarks>
        public AgeException()
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var exception = new AgeException("The age file is invalid.");
        /// Console.WriteLine(exception.Message);
        /// </code>
        /// </example>
        /// </remarks>
        public AgeException(string? message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AgeException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        /// <param name="innerException">The inner exception.</param>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// var inner = new InvalidOperationException();
        /// var exception = new AgeException("The age file is invalid.", inner);
        /// Console.WriteLine(exception.InnerException is InvalidOperationException);
        /// </code>
        /// </example>
        /// </remarks>
        public AgeException(string? message, Exception? innerException)
            : base(message, innerException)
        {
        }
    }

    /// <summary>
    /// Represents an age file for which none of the supplied identities matched a
    /// recipient stanza.
    /// </summary>
    public sealed class AgeNoIdentityMatchException : AgeException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgeNoIdentityMatchException"/>
        /// class.
        /// </summary>
        /// <param name="stanzaTypes">The recipient stanza types in header order.</param>
        /// <param name="errors">The non-fatal identity failures in identity order.</param>
        public AgeNoIdentityMatchException(
            IReadOnlyList<string> stanzaTypes,
            IReadOnlyList<Exception> errors)
            : base("No identity matched the age file recipients.")
        {
            ArgumentNullException.ThrowIfNull(stanzaTypes);
            ArgumentNullException.ThrowIfNull(errors);
            this.StanzaTypes = [.. stanzaTypes];
            this.Errors = [.. errors];
        }

        /// <summary>
        /// Gets the recipient stanza types in header order.
        /// </summary>
        public IReadOnlyList<string> StanzaTypes
        {
            get;
        }

        /// <summary>
        /// Gets the non-fatal identity failures in identity order.
        /// </summary>
        public IReadOnlyList<Exception> Errors
        {
            get;
        }
    }

    /// <summary>
    /// An identity that was not the right kind for any stanza, recorded so that a
    /// caller can tell "this key does not apply" from "this key is broken".
    /// </summary>
    internal sealed class AgeIdentityMismatchException : AgeException
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgeIdentityMismatchException"/> class.
        /// </summary>
        /// <param name="identityKind">The kind of identity that did not match.</param>
        internal AgeIdentityMismatchException(string identityKind)
            : base($"The {identityKind} identity did not match any age recipient stanza.")
        {
            this.IdentityKind = identityKind;
        }

        /// <summary>
        /// Gets the kind of identity that matched no stanza.
        /// </summary>
        internal string IdentityKind
        {
            get;
        }
    }
}
