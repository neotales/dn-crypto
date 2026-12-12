using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age
{

    /// <summary>
    /// What a plugin returned when it was asked to wrap a file key: the stanzas to
    /// put in the age header, and the labels the plugin declared for them.
    /// </summary>
    internal sealed record AgePluginWrapResult
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AgePluginWrapResult"/> class.
        /// </summary>
        /// <param name="stanzas">The recipient stanzas the plugin produced.</param>
        /// <param name="labels">The labels the plugin declared for them.</param>
        public AgePluginWrapResult(
            IReadOnlyList<Stanza> stanzas,
            IReadOnlyList<string> labels)
        {
            this.Stanzas = stanzas;
            this.Labels = labels;
        }

        /// <summary>
        /// Gets the recipient stanzas the plugin produced.
        /// </summary>
        public IReadOnlyList<Stanza> Stanzas
        {
            get;
        }

        /// <summary>
        /// Gets the labels the plugin declared, which encryption compares across every
        /// recipient on a file.
        /// </summary>
        public IReadOnlyList<string> Labels
        {
            get;
        }
    }

    /// <summary>
    /// The client half of the age plugin protocol: it starts the plugin process,
    /// drives one state machine to completion, and turns what comes back into stanzas
    /// or a file key.
    /// </summary>
    internal static class AgePluginClient
    {
        private static readonly TimeSpan waitTimerDelay = TimeSpan.FromSeconds(5);

        /// <summary>
        /// Runs the recipient-v1 state machine and returns the stanzas the plugin built.
        /// </summary>
        /// <param name="name">The plugin name, which selects the executable.</param>
        /// <param name="encoding">The plugin recipient encoding.</param>
        /// <param name="fileKey">The file key to wrap.</param>
        /// <param name="identity">Whether the encoding is an identity encoding.</param>
        /// <param name="ui">How the plugin asks the user for input.</param>
        /// <param name="options">The interaction options, or the defaults.</param>
        /// <returns>The stanzas and labels the plugin returned.</returns>
        /// <exception cref="AgePluginNoMatchException">The plugin declined the recipient.</exception>
        /// <exception cref="AgePluginProtocolException">The plugin did not follow the protocol.</exception>
        /// <exception cref="AgePluginProcessException">The plugin could not be started or died.</exception>
        public static AgePluginWrapResult Wrap(
            string name,
            string encoding,
            byte[] fileKey,
            bool identity,
            AgePluginClientUI ui,
            AgePluginClientOptions? options)
        {
            ArgumentNullException.ThrowIfNull(fileKey);
            using var connection = AgePluginConnection.Start(name, "recipient-v1", options);
            try
            {
                Write(
                    name,
                    connection,
                    new Stanza(identity ? "add-identity" : "add-recipient", [encoding], []));
                WriteGrease(name, connection);
                Write(name, connection, new Stanza("wrap-file-key", [], fileKey));
                Write(name, connection, new Stanza("extension-labels", [], []));
                Write(name, connection, new Stanza("done", [], []));

                var stanzas = new List<Stanza>();
                IReadOnlyList<string>? labels = null;
                var finished = false;
                while (!finished)
                {
                    var incoming = Read(name, connection, ui);
                    switch (incoming.Type)
                    {
                        case "recipient-stanza":
                            ValidateRecipientResponse(name, incoming);
                            stanzas.Add(new Stanza(
                                incoming.Args[1],
                                incoming.Args[2..],
                                incoming.Body));
                            WriteAck(name, connection);
                            break;
                        case "labels":
                            if (labels is not null)
                                throw new AgePluginProtocolException(name, "received repeated labels");
                            labels = [.. incoming.Args];
                            WriteAck(name, connection);
                            break;
                        case "error":
                            WriteAck(name, connection);
                            throw PluginError(name, incoming.Body);
                        case "done":
                            finished = true;
                            break;
                        default:
                            if (!Handle(name, connection, ui, incoming))
                                Write(name, connection, new Stanza("unsupported", [], []));
                            break;
                    }
                }

                if (stanzas.Count == 0)
                    throw new AgePluginProtocolException(name, "received zero recipient stanzas");

                return new AgePluginWrapResult(stanzas, labels ?? []);
            }
            catch (AgePluginException)
            {
                throw;
            }
            catch (AgePluginWireException exception)
            {
                throw new AgePluginProtocolException(name, "the plugin protocol failed", exception);
            }
            catch (IOException exception)
            {
                throw new AgePluginProtocolException(name, "the plugin process pipe failed", exception);
            }
        }

        /// <summary>
        /// Runs the identity-v1 state machine and returns the file key the plugin
        /// recovered.
        /// </summary>
        /// <param name="name">The plugin name, which selects the executable.</param>
        /// <param name="encoding">The plugin identity encoding.</param>
        /// <param name="stanzas">The recipient stanzas from the age header.</param>
        /// <param name="ui">How the plugin asks the user for input.</param>
        /// <param name="options">The interaction options, or the defaults.</param>
        /// <returns>The 16-byte file key.</returns>
        /// <exception cref="AgePluginNoMatchException">The plugin matched no stanza.</exception>
        /// <exception cref="AgePluginProtocolException">The plugin did not follow the protocol.</exception>
        /// <exception cref="AgePluginProcessException">The plugin could not be started or died.</exception>
        public static byte[] Unwrap(
            string name,
            string encoding,
            IReadOnlyList<Stanza> stanzas,
            AgePluginClientUI ui,
            AgePluginClientOptions? options)
        {
            ArgumentNullException.ThrowIfNull(stanzas);
            using var connection = AgePluginConnection.Start(name, "identity-v1", options);
            byte[]? fileKey = null;
            var returned = false;
            try
            {
                Write(name, connection, new Stanza("add-identity", [encoding], []));
                WriteGrease(name, connection);
                foreach (var stanza in stanzas)
                {
                    var arguments = new string[stanza.Args.Length + 2];
                    arguments[0] = "0";
                    arguments[1] = stanza.Type;
                    Array.Copy(stanza.Args, 0, arguments, 2, stanza.Args.Length);
                    Write(name, connection, new Stanza("recipient-stanza", arguments, stanza.Body));
                }

                Write(name, connection, new Stanza("done", [], []));
                var finished = false;
                while (!finished)
                {
                    var incoming = Read(name, connection, ui);
                    switch (incoming.Type)
                    {
                        case "file-key":
                            try
                            {
                                ValidateFileKey(name, incoming, fileKey is not null);
                                fileKey = incoming.Body;
                            }
                            catch
                            {
                                CryptographicOperations.ZeroMemory(incoming.Body);
                                throw;
                            }

                            WriteAck(name, connection);
                            break;
                        case "error":
                            WriteAck(name, connection);
                            throw PluginError(name, incoming.Body);
                        case "done":
                            finished = true;
                            break;
                        default:
                            if (!Handle(name, connection, ui, incoming))
                                Write(name, connection, new Stanza("unsupported", [], []));
                            break;
                    }
                }

                if (fileKey is null)
                {
                    throw new AgePluginNoMatchException(
                        name,
                        [.. stanzas.Select(stanza => stanza.Type)]);
                }

                returned = true;
                return fileKey;
            }
            catch (AgePluginException)
            {
                throw;
            }
            catch (AgePluginWireException exception)
            {
                throw new AgePluginProtocolException(name, "the plugin protocol failed", exception);
            }
            catch (IOException exception)
            {
                throw new AgePluginProtocolException(name, "the plugin process pipe failed", exception);
            }
            finally
            {
                if (!returned && fileKey is not null)
                {
                    CryptographicOperations.ZeroMemory(fileKey);
                }
            }
        }

        private static void ValidateRecipientResponse(string name, Stanza incoming)
        {
            if (incoming.Args.Length < 2)
                throw new AgePluginProtocolException(name, "recipient stanza has too few arguments");
            if (!TryParseIndex(incoming.Args[0], out var index))
                throw new AgePluginProtocolException(name, "recipient stanza has an invalid index");
            if (index != 0)
                throw new AgePluginProtocolException(name, "recipient stanza has an unexpected index");
        }

        private static void ValidateFileKey(string name, Stanza incoming, bool duplicate)
        {
            if (incoming.Args.Length != 1)
            {
                throw new AgePluginProtocolException(
                    name,
                    "file-key stanza has an invalid argument count");
            }

            if (!TryParseIndex(incoming.Args[0], out var index))
                throw new AgePluginProtocolException(name, "file-key stanza has an invalid index");
            if (index != 0)
                throw new AgePluginProtocolException(name, "file-key stanza has an unexpected index");
            if (duplicate)
                throw new AgePluginProtocolException(name, "received duplicate file-key stanzas");
        }

        private static bool TryParseIndex(string value, out int index)
        {
            return int.TryParse(
                value,
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out index);
        }

        private static void WriteAck(string name, AgePluginConnection connection)
        {
            Write(name, connection, new Stanza("ok", [], []));
        }

        private static void WriteGrease(
            string name,
            AgePluginConnection connection)
        {
            try
            {
                connection.WriteGrease();
            }
            catch (AgePluginWireException exception)
            {
                throw new AgePluginProtocolException(name, "failed to write grease", exception);
            }
            catch (IOException exception)
            {
                throw new AgePluginProtocolException(name, "failed to write grease", exception);
            }
            catch (ObjectDisposedException exception)
            {
                throw new AgePluginProtocolException(name, "failed to write grease", exception);
            }
        }

        private static Stanza Read(
            string name,
            AgePluginConnection connection,
            AgePluginClientUI ui)
        {
            System.Threading.Timer? timer = null;
            var waitTimer = ui.WaitTimer;
            if (waitTimer is not null)
            {
                timer = new System.Threading.Timer(
                    _ => InvokeWaitTimer(waitTimer, name),
                    null,
                    waitTimerDelay,
                    Timeout.InfiniteTimeSpan);
            }

            try
            {
                try
                {
                    return connection.Read();
                }
                catch (AgePluginWireException exception)
                {
                    throw new AgePluginProtocolException(
                        name,
                        "failed to read a plugin stanza",
                        exception);
                }
                catch (IOException exception)
                {
                    throw new AgePluginProtocolException(
                        name,
                        "failed to read from the plugin",
                        exception);
                }
                catch (ObjectDisposedException exception)
                {
                    throw new AgePluginProtocolException(
                        name,
                        "failed to read from the plugin",
                        exception);
                }
            }
            finally
            {
                timer?.Dispose();
            }
        }

        private static bool Handle(
            string name,
            AgePluginConnection connection,
            AgePluginClientUI ui,
            Stanza incoming)
        {
            switch (incoming.Type)
            {
                case "msg":
                    if (ui.DisplayMessage is null)
                    {
                        Write(name, connection, new Stanza("fail", [], []));
                        return true;
                    }

                    try
                    {
                        ui.DisplayMessage(name, Encoding.UTF8.GetString(incoming.Body));
                    }
                    catch (Exception)
                    {
                        Write(name, connection, new Stanza("fail", [], []));
                        return true;
                    }

                    Write(name, connection, new Stanza("ok", [], []));
                    return true;
                case "request-secret":
                case "request-public":
                    if (ui.RequestValue is null)
                    {
                        Write(name, connection, new Stanza("fail", [], []));
                        return true;
                    }

                    string value;
                    try
                    {
                        value = ui.RequestValue(
                            name,
                            Encoding.UTF8.GetString(incoming.Body),
                            incoming.Type == "request-secret");
                    }
                    catch (Exception)
                    {
                        Write(name, connection, new Stanza("fail", [], []));
                        return true;
                    }

                    if (value is null)
                    {
                        Write(name, connection, new Stanza("fail", [], []));
                        return true;
                    }

                    var secret = Encoding.UTF8.GetBytes(value);
                    try
                    {
                        Write(
                            name,
                            connection,
                            new Stanza("ok", [], secret));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(secret);
                    }

                    return true;
                case "confirm":
                    return HandleConfirm(name, connection, ui, incoming);
                default:
                    return false;
            }
        }

        private static bool HandleConfirm(
            string name,
            AgePluginConnection connection,
            AgePluginClientUI ui,
            Stanza incoming)
        {
            if (incoming.Args.Length is < 1 or > 2)
            {
                throw new AgePluginProtocolException(
                    name,
                    "confirm stanza has an invalid argument count");
            }

            if (ui.Confirm is null)
            {
                Write(name, connection, new Stanza("fail", [], []));
                return true;
            }

            byte[] yes;
            byte[] no = [];
            try
            {
                yes = AgeBase64.Decode(incoming.Args[0]);
                if (incoming.Args.Length == 2)
                    no = AgeBase64.Decode(incoming.Args[1]);
            }
            catch (FormatException exception)
            {
                throw new AgePluginProtocolException(
                    name,
                    "confirm stanza has invalid options",
                    exception);
            }

            bool choseYes;
            try
            {
                choseYes = ui.Confirm(
                    name,
                    Encoding.UTF8.GetString(incoming.Body),
                    Encoding.UTF8.GetString(yes),
                    Encoding.UTF8.GetString(no));
            }
            catch (Exception)
            {
                Write(name, connection, new Stanza("fail", [], []));
                return true;
            }

            var result = choseYes ? "yes" : "no";
            Write(name, connection, new Stanza("ok", [result], []));
            return true;
        }

        private static void InvokeWaitTimer(Action<string> callback, string name)
        {
            try
            {
                callback(name);
            }
            catch (Exception)
            {
            }
        }

        private static AgePluginException PluginError(string name, byte[] body)
        {
            return new AgePluginException($"{name} plugin: {Encoding.UTF8.GetString(body)}")
            {
                PluginName = name,
            };
        }

        private static void Write(
            string name,
            AgePluginConnection connection,
            Stanza stanza)
        {
            try
            {
                connection.Write(stanza);
            }
            catch (AgePluginWireException exception)
            {
                throw new AgePluginProtocolException(
                    name,
                    "failed to write a plugin stanza",
                    exception);
            }
            catch (IOException exception)
            {
                throw new AgePluginProtocolException(
                    name,
                    "failed to write to the plugin",
                    exception);
            }
            catch (ObjectDisposedException exception)
            {
                throw new AgePluginProtocolException(
                    name,
                    "failed to write to the plugin",
                    exception);
            }
        }
    }
}
