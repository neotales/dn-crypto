using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Reflection;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// Exposes age recipient and identity implementations through the age plugin
    /// protocol.
    /// </summary>
    public sealed class AgePluginServer
    {
        private const int ProtocolErrorCode = 1;
        private const int InteractionErrorCode = 2;
        private const int CallbackErrorCode = 3;
        private const int UnsupportedStateMachineCode = 4;

        private static readonly Encoding strictUtf8 = new UTF8Encoding(
            encoderShouldEmitUTF8Identifier: false,
            throwOnInvalidBytes: true);

        private readonly string name;
        private Func<byte[], AgeRecipient?>? recipientHandler;
        private Func<byte[], AgeRecipient?>? identityAsRecipientHandler;
        private Func<byte[], AgeIdentity?>? identityHandler;
        private Stream input = Console.OpenStandardInput();
        private TextWriter output = Console.Out;
        private TextWriter error = Console.Error;
        private StreamWriter? outputWriter;
        private StreamWriter? errorWriter;
        private bool running;
        private bool broken;
        private int callbackErrorCode;

        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginServer"/> class.
        /// </summary>
        /// <param name="name">The case-insensitive plugin name.</param>
        public AgePluginServer(string name)
        {
            ArgumentNullException.ThrowIfNull(name);
            if (!AgePluginEncoding.IsValidName(name))
                throw new ArgumentException("The age plugin name is invalid.", nameof(name));

            this.name = name.ToLowerInvariant();
        }

        /// <summary>
        /// Gets the lower-case plugin name.
        /// </summary>
        /// <value>The plugin name.</value>
        public string Name => this.name;

        /// <summary>
        /// Registers a callback that parses a plugin recipient payload.
        /// </summary>
        /// <param name="handler">The recipient callback.</param>
        public void HandleRecipient(Func<byte[], AgeRecipient?> handler)
        {
            this.SetHandler(
                ref this.recipientHandler,
                handler,
                "A recipient callback is already registered.");
        }

        /// <summary>
        /// Registers a callback that parses an identity for use as a recipient.
        /// </summary>
        /// <param name="handler">The identity-as-recipient callback.</param>
        public void HandleIdentityAsRecipient(Func<byte[], AgeRecipient?> handler)
        {
            this.SetHandler(
                ref this.identityAsRecipientHandler,
                handler,
                "An identity-as-recipient callback is already registered.");
        }

        /// <summary>
        /// Registers a callback that parses a plugin identity payload.
        /// </summary>
        /// <param name="handler">The identity callback.</param>
        public void HandleIdentity(Func<byte[], AgeIdentity?> handler)
        {
            this.SetHandler(
                ref this.identityHandler,
                handler,
                "An identity callback is already registered.");
        }

        /// <summary>
        /// Registers a recipient callback that receives the complete encoding.
        /// </summary>
        /// <param name="handler">The recipient callback.</param>
        public void HandleRecipientEncoding(Func<string, AgeRecipient?> handler)
        {
            ArgumentNullException.ThrowIfNull(handler);
            this.HandleRecipient(
                data => handler(AgePluginEncoding.EncodeRecipient(this.name, data)));
        }

        /// <summary>
        /// Registers an identity-as-recipient callback that receives the complete
        /// encoding.
        /// </summary>
        /// <param name="handler">The identity-as-recipient callback.</param>
        public void HandleIdentityEncodingAsRecipient(Func<string, AgeRecipient?> handler)
        {
            ArgumentNullException.ThrowIfNull(handler);
            this.HandleIdentityAsRecipient(
                data => handler(AgePluginEncoding.EncodeIdentity(this.name, data)));
        }

        /// <summary>
        /// Registers an identity callback that receives the complete encoding.
        /// </summary>
        /// <param name="handler">The identity callback.</param>
        public void HandleIdentityEncoding(Func<string, AgeIdentity?> handler)
        {
            ArgumentNullException.ThrowIfNull(handler);
            this.HandleIdentity(
                data => handler(AgePluginEncoding.EncodeIdentity(this.name, data)));
        }

        /// <summary>
        /// Sets the protocol input, output, and error streams.
        /// </summary>
        /// <param name="input">The protocol input stream.</param>
        /// <param name="output">The protocol output writer.</param>
        /// <param name="error">The diagnostic error writer.</param>
        public void SetIO(Stream input, TextWriter output, TextWriter error)
        {
            this.ThrowIfRunning();
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentNullException.ThrowIfNull(error);

            this.DisposeStreamWriters();
            this.input = input;
            this.output = output;
            this.error = error;
            this.outputWriter = null;
            this.errorWriter = null;
        }

        /// <summary>
        /// Sets the protocol input, output, and error streams.
        /// </summary>
        /// <param name="input">The protocol input stream.</param>
        /// <param name="output">The protocol output stream.</param>
        /// <param name="error">The diagnostic error stream.</param>
        public void SetIO(Stream input, Stream output, Stream error)
        {
            this.ThrowIfRunning();
            ArgumentNullException.ThrowIfNull(input);
            ArgumentNullException.ThrowIfNull(output);
            ArgumentNullException.ThrowIfNull(error);

            this.DisposeStreamWriters();
            this.input = input;
            this.outputWriter = new StreamWriter(
                output,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                bufferSize: 1024,
                leaveOpen: true);
            this.errorWriter = new StreamWriter(
                error,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                bufferSize: 1024,
                leaveOpen: true);
            this.output = this.outputWriter;
            this.error = this.errorWriter;
        }

        /// <summary>
        /// Runs the state machine selected by the command-line age-plugin argument.
        /// </summary>
        /// <returns>The process exit code.</returns>
        public int Main()
        {
            var argument = Environment.GetCommandLineArgs()
                .FirstOrDefault(value => value.StartsWith(
                    "--age-plugin=",
                    StringComparison.Ordinal));
            var stateMachine = argument?["--age-plugin=".Length..];
            return this.Main(stateMachine);
        }

        /// <summary>
        /// Runs a named plugin state machine.
        /// </summary>
        /// <param name="stateMachine">The state-machine name.</param>
        /// <returns>The process exit code.</returns>
        public int Main(string? stateMachine)
        {
            return stateMachine switch
            {
                "recipient-v1" => this.RecipientV1(),
                "identity-v1" => this.IdentityV1(),
                _ => this.Fatal(
                    "unknown plugin state machine",
                    UnsupportedStateMachineCode),
            };
        }

        /// <summary>
        /// Runs a named plugin state machine.
        /// </summary>
        /// <param name="stateMachine">The state-machine name.</param>
        /// <returns>The process exit code.</returns>
        public int Run(string? stateMachine)
        {
            return this.Main(stateMachine);
        }

        /// <summary>
        /// Runs the state machine selected by the command-line age-plugin argument.
        /// </summary>
        /// <returns>The process exit code.</returns>
        public int Run()
        {
            return this.Main();
        }

        /// <summary>
        /// Runs the recipient-v1 state machine.
        /// </summary>
        /// <returns>The process exit code.</returns>
        public int RecipientV1()
        {
            return this.Execute(this.RecipientV1Core);
        }

        /// <summary>
        /// Runs the identity-v1 state machine.
        /// </summary>
        /// <returns>The process exit code.</returns>
        public int IdentityV1()
        {
            return this.Execute(this.IdentityV1Core);
        }

        /// <summary>
        /// Requests that the client display a message.
        /// </summary>
        /// <param name="message">The message to display.</param>
        /// <exception cref="AgePluginServerInteractionException">
        /// Thrown when the client declines the request or the interaction fails.
        /// </exception>
        public void DisplayMessage(string message)
        {
            ArgumentNullException.ThrowIfNull(message);
            this.EnsureInteractionAllowed();

            try
            {
                this.WriteInteraction(
                    new Stanza("msg", [], this.EncodeText(message)));
                var response = this.ReadInteractionStanza();
                if (response.Type == "fail")
                {
                    this.ExpectNoBody(response, 0);
                    throw new AgePluginServerInteractionException(
                        "the client declined to display a message");
                }

                this.ExpectOkNoBody(response);
            }
            catch (AgePluginServerInteractionException)
            {
                throw;
            }
            catch (Exception exception) when (this.IsTransportException(exception))
            {
                throw this.BrokenInteraction();
            }
        }

        /// <summary>
        /// Requests a public or secret value from the client.
        /// </summary>
        /// <param name="prompt">The value prompt.</param>
        /// <param name="secret">Whether the value is secret.</param>
        /// <returns>The value returned by the client.</returns>
        /// <exception cref="AgePluginServerInteractionException">
        /// Thrown when the client declines the request or the interaction fails.
        /// </exception>
        public string RequestValue(string prompt, bool secret)
        {
            ArgumentNullException.ThrowIfNull(prompt);
            this.EnsureInteractionAllowed();

            try
            {
                var type = secret ? "request-secret" : "request-public";
                this.WriteInteraction(
                    new Stanza(type, [], this.EncodeText(prompt)));
                var response = this.ReadInteractionStanza();
                if (response.Type == "fail")
                {
                    this.ExpectNoBody(response, 0);
                    throw new AgePluginServerInteractionException(
                        "the client declined to provide a value");
                }

                this.ExpectOk(response, 0, allowBody: true);
                return this.DecodeText(response.Body);
            }
            catch (AgePluginServerInteractionException)
            {
                throw;
            }
            catch (Exception exception) when (this.IsTransportException(exception))
            {
                throw this.BrokenInteraction();
            }
        }

        /// <summary>
        /// Requests a confirmation from the client.
        /// </summary>
        /// <param name="prompt">The confirmation prompt.</param>
        /// <param name="yes">The text for the affirmative choice.</param>
        /// <param name="no">The text for the negative choice, or an empty string.</param>
        /// <returns><see langword="true"/> when the affirmative choice was made.</returns>
        /// <exception cref="AgePluginServerInteractionException">
        /// Thrown when the client declines the request or the interaction fails.
        /// </exception>
        public bool Confirm(string prompt, string yes, string no = "")
        {
            ArgumentNullException.ThrowIfNull(prompt);
            ArgumentNullException.ThrowIfNull(yes);
            ArgumentNullException.ThrowIfNull(no);
            this.EnsureInteractionAllowed();

            try
            {
                var arguments = new List<string>
                {
                    AgeBase64.Encode(this.EncodeText(yes)),
                };
                if (no.Length != 0)
                    arguments.Add(AgeBase64.Encode(this.EncodeText(no)));

                this.WriteInteraction(
                    new Stanza(
                        "confirm",
                        [.. arguments],
                        this.EncodeText(prompt)));
                var response = this.ReadInteractionStanza();
                if (response.Type == "fail")
                {
                    this.ExpectNoBody(response, 0);
                    throw new AgePluginServerInteractionException(
                        "the client declined to confirm the request");
                }

                this.ExpectOk(response, 1, allowBody: false);
                if (response.Args[0] is not ("yes" or "no"))
                    throw this.BrokenInteraction();

                return response.Args[0] == "yes";
            }
            catch (AgePluginServerInteractionException)
            {
                throw;
            }
            catch (Exception exception) when (this.IsTransportException(exception))
            {
                throw this.BrokenInteraction();
            }
        }

        private void SetHandler<T>(
            ref T? field,
            T handler,
            string message)
            where T : class
        {
            this.ThrowIfRunning();
            ArgumentNullException.ThrowIfNull(handler);
            if (field is not null)
                throw new InvalidOperationException(message);

            field = handler;
        }

        private int Execute(Func<int> action)
        {
            this.ThrowIfRunning();
            this.running = true;
            this.broken = false;
            this.callbackErrorCode = CallbackErrorCode;
            try
            {
                return action();
            }
            catch (AgePluginServerInteractionException) when (this.broken)
            {
                return InteractionErrorCode;
            }
            catch (Exception)
            {
                return this.Fatal("the plugin protocol failed", ProtocolErrorCode);
            }
            finally
            {
                this.FlushWriters();
                this.running = false;
            }
        }

        private int RecipientV1Core()
        {
            if (this.recipientHandler is null && this.identityAsRecipientHandler is null)
                return this.Fatal("recipient-v1 is not supported", ProtocolErrorCode);

            var recipientStrings = new List<string>();
            var identityStrings = new List<string>();
            var fileKeys = new List<byte[]>();
            var supportsLabels = false;
            var done = false;
            while (!done)
            {
                var stanza = this.ReadStanza();
                switch (stanza.Type)
                {
                    case "add-recipient":
                        this.ExpectNoBody(stanza, 1);
                        recipientStrings.Add(stanza.Args[0]);
                        break;
                    case "add-identity":
                        this.ExpectNoBody(stanza, 1);
                        identityStrings.Add(stanza.Args[0]);
                        break;
                    case "extension-labels":
                        this.ExpectNoBody(stanza, 0);
                        supportsLabels = true;
                        break;
                    case "wrap-file-key":
                        this.ExpectBody(stanza, 0);
                        fileKeys.Add([.. stanza.Body]);
                        break;
                    case "done":
                        this.ExpectNoBody(stanza, 0);
                        done = true;
                        break;
                    default:
                        break;
                }
            }

            if (recipientStrings.Count + identityStrings.Count == 0)
                return this.Fatal("no recipients or identities were provided", ProtocolErrorCode);
            if (fileKeys.Count == 0)
                return this.Fatal("no file keys were provided", ProtocolErrorCode);

            var recipients = this.ParseRecipients(recipientStrings, identityStrings);
            if (recipients is null)
                return this.callbackErrorCode;

            var output = new List<Stanza>[fileKeys.Count];
            var labels = Array.Empty<string>();
            var labelsSet = false;
            for (var fileIndex = 0; fileIndex < fileKeys.Count; fileIndex++)
            {
                var fileStanzas = new List<Stanza>();
                for (var recipientIndex = 0; recipientIndex < recipients.Count; recipientIndex++)
                {
                    var registration = recipients[recipientIndex];
                    RecipientWrapResult result;
                    try
                    {
                        result = this.WrapRecipient(registration.Recipient, fileKeys[fileIndex]);
                    }
                    catch (Exception)
                    {
                        if (this.broken)
                            return InteractionErrorCode;
                        return this.RecipientError(
                            registration.ErrorIndex,
                            registration.IsIdentity);
                    }

                    if (this.broken)
                        return InteractionErrorCode;
                    if (result.Stanzas.Count == 0)
                    {
                        return this.RecipientError(
                            registration.ErrorIndex,
                            registration.IsIdentity);
                    }

                    if (!labelsSet)
                    {
                        labels = [.. result.Labels];
                        labelsSet = true;
                    }
                    else if (!labels.SequenceEqual(result.Labels, StringComparer.Ordinal))
                    {
                        return this.RecipientError(
                            registration.ErrorIndex,
                            registration.IsIdentity);
                    }

                    fileStanzas.AddRange(result.Stanzas);
                }

                output[fileIndex] = fileStanzas;
            }

            this.SendGrease();
            if (supportsLabels)
            {
                this.WriteStanza(new Stanza("labels", labels, []));
                this.ExpectOk();
            }

            for (var fileIndex = 0; fileIndex < output.Length; fileIndex++)
            {
                foreach (var stanza in output[fileIndex])
                {
                    var arguments = new string[stanza.Args.Length + 2];
                    arguments[0] = fileIndex.ToString(CultureInfo.InvariantCulture);
                    arguments[1] = stanza.Type;
                    Array.Copy(stanza.Args, 0, arguments, 2, stanza.Args.Length);
                    this.WriteStanza(
                        new Stanza("recipient-stanza", arguments, stanza.Body));
                    this.ExpectOk();
                }

                this.SendGrease();
            }

            this.WriteStanza(new Stanza("done", [], []));
            return 0;
        }

        private int IdentityV1Core()
        {
            if (this.identityHandler is null)
                return this.Fatal("identity-v1 is not supported", ProtocolErrorCode);

            var files = new List<List<Stanza>>();
            var identityStrings = new List<string>();
            var done = false;
            while (!done)
            {
                var stanza = this.ReadStanza();
                switch (stanza.Type)
                {
                    case "add-identity":
                        this.ExpectNoBody(stanza, 1);
                        identityStrings.Add(stanza.Args[0]);
                        break;
                    case "recipient-stanza":
                        this.AddRecipientStanza(stanza, files);
                        break;
                    case "done":
                        this.ExpectNoBody(stanza, 0);
                        done = true;
                        break;
                    default:
                        break;
                }
            }

            if (identityStrings.Count == 0)
                return this.Fatal("no identities were provided", ProtocolErrorCode);
            if (files.Count == 0)
                return this.Fatal("no recipient stanzas were provided", ProtocolErrorCode);

            var identities = this.ParseIdentities(identityStrings);
            if (identities is null)
                return this.callbackErrorCode;

            for (var fileIndex = 0; fileIndex < files.Count; fileIndex++)
            {
                this.SendGrease();
                foreach (var identity in identities)
                {
                    byte[]? fileKey;
                    try
                    {
                        fileKey = identity.Unwrap(files[fileIndex]);
                    }
                    catch (Exception exception)
                    {
                        if (this.broken)
                            return InteractionErrorCode;
                        if (this.IsNoMatch(exception))
                            continue;
                        if (!this.SendError(
                                ["stanza", fileIndex.ToString(CultureInfo.InvariantCulture), "0"],
                                "the identity could not be unwrapped"))
                        {
                            return ProtocolErrorCode;
                        }

                        break;
                    }

                    if (fileKey is null)
                        continue;

                    this.WriteStanza(
                        new Stanza(
                            "file-key",
                            [fileIndex.ToString(CultureInfo.InvariantCulture)],
                            fileKey));
                    this.ExpectOk();
                    break;
                }
            }

            this.WriteStanza(new Stanza("done", [], []));
            return 0;
        }

        private List<RecipientRegistration>? ParseRecipients(
            List<string> recipientStrings,
            List<string> identityStrings)
        {
            var recipients = new List<RecipientRegistration>();
            for (var index = 0; index < recipientStrings.Count; index++)
            {
                if (!AgePluginEncoding.TryParseRecipient(
                        recipientStrings[index],
                        out var parsedName,
                        out var data) ||
                    !string.Equals(parsedName, this.name, StringComparison.Ordinal) ||
                    this.recipientHandler is null)
                {
                    this.callbackErrorCode = this.RecipientError(index, isIdentity: false);
                    return null;
                }

                try
                {
                    var recipient = this.recipientHandler(data);
                    if (recipient is null)
                    {
                        this.callbackErrorCode = this.RecipientError(index, isIdentity: false);
                        return null;
                    }

                    recipients.Add(new RecipientRegistration(recipient, index, false));
                }
                catch (Exception)
                {
                    this.callbackErrorCode = this.RecipientError(index, isIdentity: false);
                    return null;
                }
            }

            for (var index = 0; index < identityStrings.Count; index++)
            {
                if (!AgePluginEncoding.TryParseIdentity(
                        identityStrings[index],
                        out var parsedName,
                        out var data) ||
                    !string.Equals(parsedName, this.name, StringComparison.Ordinal) ||
                    this.identityAsRecipientHandler is null)
                {
                    this.callbackErrorCode = this.IdentityError(index);
                    return null;
                }

                try
                {
                    var recipient = this.identityAsRecipientHandler(data);
                    if (recipient is null)
                    {
                        this.callbackErrorCode = this.IdentityError(index);
                        return null;
                    }

                    recipients.Add(new RecipientRegistration(recipient, index, true));
                }
                catch (Exception)
                {
                    this.callbackErrorCode = this.IdentityError(index);
                    return null;
                }
            }

            return recipients;
        }

        private List<AgeIdentity>? ParseIdentities(List<string> identityStrings)
        {
            var identities = new List<AgeIdentity>();
            for (var index = 0; index < identityStrings.Count; index++)
            {
                if (!AgePluginEncoding.TryParseIdentity(
                        identityStrings[index],
                        out var parsedName,
                        out var data) ||
                    !string.Equals(parsedName, this.name, StringComparison.Ordinal) ||
                    this.identityHandler is null)
                {
                    this.callbackErrorCode = this.IdentityError(index);
                    return null;
                }

                try
                {
                    var identity = this.identityHandler(data);
                    if (identity is null)
                    {
                        this.callbackErrorCode = this.IdentityError(index);
                        return null;
                    }

                    identities.Add(identity);
                }
                catch (Exception)
                {
                    this.callbackErrorCode = this.IdentityError(index);
                    return null;
                }
            }

            return identities;
        }

        private void AddRecipientStanza(
            Stanza stanza,
            List<List<Stanza>> files)
        {
            if (stanza.Args.Length < 2)
                throw new ServerProtocolException();

            if (!this.TryParseIndex(stanza.Args[0], out var index) || index < 0)
                throw new ServerProtocolException();

            var recipientStanza = new Stanza(
                stanza.Args[1],
                stanza.Args[2..],
                stanza.Body);
            if (files.Count == 0)
            {
                if (index != 0)
                    throw new ServerProtocolException();

                files.Add([recipientStanza]);
                return;
            }

            if (index == files.Count - 1)
            {
                files[index].Add(recipientStanza);
                return;
            }

            if (index == files.Count)
            {
                files.Add([recipientStanza]);
                return;
            }

            throw new ServerProtocolException();
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2070",
            Justification = "The wrap implementation is supplied by the plugin callback.")]
        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2072",
            Justification = "The wrap implementation is supplied by the plugin callback.")]
        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The wrap implementation is supplied by the plugin callback.")]
        private RecipientWrapResult WrapRecipient(
            AgeRecipient recipient,
            byte[] fileKey)
        {
            var labeledMethod = this.FindWrapWithLabelsMethod(recipient, parameterCount: 2);
            if (labeledMethod is not null)
            {
                var arguments = new object?[] { fileKey, null };
                var value = labeledMethod.Invoke(recipient, arguments);
                var labels = this.GetLabels(value, arguments[1]);
                return new RecipientWrapResult(
                    this.GetStanzas(value),
                    labels);
            }

            var pluginMethod = this.FindWrapWithLabelsMethod(recipient, parameterCount: 1);
            if (pluginMethod is not null)
            {
                var value = pluginMethod.Invoke(recipient, [fileKey]);
                return new RecipientWrapResult(
                    this.GetStanzas(value),
                    this.GetLabels(value, null));
            }

            var wrapMethod = this.FindWrapMethod(recipient);
            var wrapped = wrapMethod.Invoke(recipient, [fileKey]);
            return new RecipientWrapResult(
                this.GetStanzas(wrapped),
                this.GetRecipientLabels(recipient));
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The wrap implementation is supplied by the plugin callback.")]
        private MethodInfo? FindWrapWithLabelsMethod(
            AgeRecipient recipient,
            int parameterCount)
        {
            if (parameterCount == 2)
            {
                foreach (var interfaceType in recipient.GetType().GetInterfaces())
                {
                    if (!string.Equals(
                            interfaceType.Name,
                            "IAgeRecipientWithLabels",
                            StringComparison.Ordinal))
                    {
                        continue;
                    }

                    var interfaceMethod = interfaceType.GetMethod("WrapWithLabels");
                    if (this.IsFileKeyMethod(interfaceMethod, parameterCount))
                        return interfaceMethod;
                }
            }

            return recipient.GetType()
                .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .FirstOrDefault(method =>
                    string.Equals(method.Name, "WrapWithLabels", StringComparison.Ordinal) &&
                    this.IsFileKeyMethod(method, parameterCount));
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The wrap implementation is supplied by the plugin callback.")]
        private MethodInfo FindWrapMethod(AgeRecipient recipient)
        {
            return recipient.GetType()
                .GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .FirstOrDefault(method =>
                    string.Equals(method.Name, "Wrap", StringComparison.Ordinal) &&
                    this.IsFileKeyMethod(method, parameterCount: 1)) ??
                throw new ServerProtocolException();
        }

        private bool IsFileKeyMethod(MethodInfo? method, int parameterCount)
        {
            if (method is null)
                return false;

            var parameters = method.GetParameters();
            return parameters.Length == parameterCount &&
                parameters[0].ParameterType == typeof(byte[]);
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The wrap result is supplied by the plugin callback.")]
        private Stanza[] GetStanzas(object? value)
        {
            if (value is Stanza stanza)
                return [stanza];

            if (value is IEnumerable<Stanza> stanzas)
                return [.. stanzas];

            if (value is not null)
            {
                var property = value.GetType().GetProperty(
                    "Stanzas",
                    BindingFlags.Instance | BindingFlags.Public);
                if (property?.GetValue(value) is IEnumerable<Stanza> result)
                    return [.. result];
            }

            throw new ServerProtocolException();
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The wrap result is supplied by the plugin callback.")]
        private string[] GetLabels(object? value, object? argument)
        {
            if (argument is IEnumerable<string> labels)
                return [.. labels];

            if (value is not null)
            {
                var property = value.GetType().GetProperty(
                    "Labels",
                    BindingFlags.Instance | BindingFlags.Public);
                if (property?.GetValue(value) is IEnumerable<string> result)
                    return [.. result];
            }

            return [];
        }

        [UnconditionalSuppressMessage(
            "Trimming",
            "IL2075",
            Justification = "The optional labels property is supplied by the plugin callback.")]
        private string[] GetRecipientLabels(AgeRecipient recipient)
        {
            if (recipient is IAgePluginServerRecipientLabels labeled)
                return labeled.Labels?.ToArray() ?? [];

            try
            {
                var property = recipient.GetType().GetProperty(
                    "Labels",
                    BindingFlags.Instance | BindingFlags.Public);
                if (property?.GetValue(recipient) is IEnumerable<string> labels)
                    return [.. labels];
            }
            catch (Exception)
            {
            }

            return [];
        }

        private void SendGrease()
        {
            AgePluginWire.WriteGreaseAlways(this.output);
            this.ExpectUnsupported();
        }

        private void WriteStanza(Stanza stanza)
        {
            AgePluginWire.Write(this.output, stanza);
        }

        private Stanza ReadStanza()
        {
            return AgePluginWire.Read(this.input);
        }

        private void ExpectOk()
        {
            var response = this.ReadStanza();
            if (response.Type != "ok")
                throw new ServerProtocolException();

            this.ExpectNoBody(response, 0);
        }

        private void ExpectUnsupported()
        {
            var response = this.ReadStanza();
            if (response.Type != "unsupported")
                throw new ServerProtocolException();

            this.ExpectNoBody(response, 0);
        }

        private void ExpectNoBody(Stanza stanza, int argumentCount)
        {
            if (stanza.Args.Length != argumentCount || stanza.Body.Length != 0)
                throw new ServerProtocolException();
        }

        private void ExpectBody(Stanza stanza, int argumentCount)
        {
            if (stanza.Args.Length != argumentCount || stanza.Body.Length == 0)
                throw new ServerProtocolException();
        }

        private void ExpectOkNoBody(Stanza stanza)
        {
            if (stanza.Type != "ok")
                throw this.BrokenInteraction();

            this.ExpectNoBody(stanza, 0);
        }

        private void ExpectOk(Stanza stanza, int argumentCount, bool allowBody)
        {
            if (stanza.Type != "ok")
                throw this.BrokenInteraction();
            if (stanza.Args.Length != argumentCount)
                throw this.BrokenInteraction();
            if (!allowBody && stanza.Body.Length != 0)
                throw this.BrokenInteraction();
        }

        private Stanza ReadInteractionStanza()
        {
            try
            {
                return AgePluginWire.Read(this.input);
            }
            catch (Exception exception) when (this.IsTransportException(exception))
            {
                throw this.BrokenInteraction();
            }
        }

        private void WriteInteraction(Stanza stanza)
        {
            try
            {
                AgePluginWire.Write(this.output, stanza);
            }
            catch (Exception exception) when (this.IsTransportException(exception))
            {
                throw this.BrokenInteraction();
            }
        }

        private void EnsureInteractionAllowed()
        {
            if (!this.running)
                throw new InvalidOperationException("The plugin state machine is not running.");
            if (this.broken)
                throw new InvalidOperationException("The plugin interaction has failed.");
        }

        private byte[] EncodeText(string value)
        {
            try
            {
                return strictUtf8.GetBytes(value);
            }
            catch (EncoderFallbackException exception)
            {
                throw new ArgumentException("The interaction text is not valid UTF-8.", exception);
            }
        }

        private string DecodeText(byte[] value)
        {
            try
            {
                return strictUtf8.GetString(value);
            }
            catch (DecoderFallbackException)
            {
                throw this.BrokenInteraction();
            }
        }

        private int RecipientError(int index, bool isIdentity)
        {
            if (isIdentity)
                return this.callbackErrorCode = this.IdentityError(index);

            if (!this.SendError(
                    ["recipient", index.ToString(CultureInfo.InvariantCulture)],
                    "the recipient could not be processed"))
            {
                return ProtocolErrorCode;
            }

            return CallbackErrorCode;
        }

        private int IdentityError(int index)
        {
            if (!this.SendError(
                    ["identity", index.ToString(CultureInfo.InvariantCulture)],
                    "the identity could not be processed"))
            {
                return ProtocolErrorCode;
            }

            return CallbackErrorCode;
        }

        private bool SendError(IReadOnlyList<string> arguments, string message)
        {
            try
            {
                this.WriteStanza(
                    new Stanza(
                        "error",
                        [.. arguments],
                        strictUtf8.GetBytes(message)));
                this.ExpectOk();
                return true;
            }
            catch (Exception)
            {
                this.Fatal("failed to write an error stanza", ProtocolErrorCode);
                return false;
            }
        }

        private AgePluginServerInteractionException BrokenInteraction()
        {
            this.broken = true;
            return new AgePluginServerInteractionException(
                "the plugin interaction failed");
        }

        private int Fatal(string message, int code)
        {
            this.WriteDiagnostic(message);
            return code;
        }

        private void WriteDiagnostic(string message)
        {
            try
            {
                this.error.Write(message);
                this.error.Write('\n');
                this.error.Flush();
            }
            catch (Exception)
            {
            }
        }

        private void FlushWriters()
        {
            try
            {
                this.output.Flush();
            }
            catch (Exception)
            {
            }

            try
            {
                this.error.Flush();
            }
            catch (Exception)
            {
            }
        }

        private void DisposeStreamWriters()
        {
            try
            {
                this.outputWriter?.Dispose();
            }
            catch (Exception)
            {
            }

            try
            {
                this.errorWriter?.Dispose();
            }
            catch (Exception)
            {
            }
        }

        private void ThrowIfRunning()
        {
            if (this.running)
                throw new InvalidOperationException("The plugin state machine is already running.");
        }

        private bool TryParseIndex(string value, out int index)
        {
            return int.TryParse(
                value,
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out index);
        }

        private bool IsNoMatch(Exception exception)
        {
            return exception is AgePluginNoMatchException ||
                string.Equals(
                    exception.GetType().Name,
                    "AgeIdentityMismatchException",
                    StringComparison.Ordinal) ||
                string.Equals(
                    exception.GetType().Name,
                    "AgeNoIdentityMatchException",
                    StringComparison.Ordinal);
        }

        private bool IsTransportException(Exception exception)
        {
            return exception is AgePluginWireException or
                EndOfStreamException or
                IOException or
                ObjectDisposedException or
                ServerProtocolException;
        }

        private sealed record RecipientRegistration(
            AgeRecipient Recipient,
            int ErrorIndex,
            bool IsIdentity);

        private sealed record RecipientWrapResult(
            IReadOnlyList<Stanza> Stanzas,
            IReadOnlyList<string> Labels);
    }

    /// <summary>
    /// Supplies labels for a recipient used by an <see cref="AgePluginServer"/>.
    /// </summary>
    public interface IAgePluginServerRecipientLabels
    {
        /// <summary>
        /// Gets the labels produced by the most recent wrap operation.
        /// </summary>
        /// <value>The recipient labels.</value>
        IReadOnlyList<string> Labels
        {
            get;
        }
    }

    /// <summary>
    /// Represents a failure while interacting with an age plugin client.
    /// </summary>
    public sealed class AgePluginServerInteractionException : AgePluginException
    {
        /// <summary>
        /// Initializes a new instance of the
        /// <see cref="AgePluginServerInteractionException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        public AgePluginServerInteractionException(string message)
            : base(message)
        {
        }

        /// <summary>
        /// Initializes a new instance of the
        /// <see cref="AgePluginServerInteractionException"/> class.
        /// </summary>
        /// <param name="message">The exception message.</param>
        /// <param name="innerException">The underlying exception.</param>
        public AgePluginServerInteractionException(
            string message,
            Exception? innerException)
            : base(message, innerException)
        {
        }
    }

    /// <summary>
    /// A state machine reached a state the protocol does not allow. It is internal
    /// because it never crosses the process boundary: the state machine turns it into
    /// a protocol error code rather than letting it reach the host as an exception.
    /// </summary>
    internal sealed class ServerProtocolException : Exception
    {
    }
}
