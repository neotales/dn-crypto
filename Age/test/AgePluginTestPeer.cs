using System.Runtime.CompilerServices;
using System.Text;

namespace Neotales.Age.Tests
{

    internal static class AgePluginTestPeer
    {
        [ModuleInitializer]
        public static void Initialize()
        {
            var protocol = Environment.GetCommandLineArgs()
                .FirstOrDefault(argument => argument.StartsWith(
                    "--age-plugin=",
                    StringComparison.Ordinal));
            if (protocol is null)
                return;

            var stateMachine = protocol["--age-plugin=".Length..];
            var name = GetPluginName();
            Environment.Exit(Run(stateMachine, name));
        }

        private static int Run(string stateMachine, string name)
        {
            try
            {
                if (string.Equals(
                    Environment.GetEnvironmentVariable("NEOTALES_AGE_PLUGIN_SERVER"),
                    "1",
                    StringComparison.Ordinal))
                {
                    return RunServer(stateMachine);
                }

                return stateMachine switch
                {
                    "recipient-v1" => RunRecipient(name),
                    "identity-v1" => RunIdentity(name),
                    _ => 2,
                };
            }
            catch (Exception)
            {
                return 1;
            }
        }

        private static int RunServer(string stateMachine)
        {
            var server = new AgePluginServer("server");
            server.HandleRecipient(_ => AgeRecipient.FromPassphrase("server", workFactor: 4));
            server.HandleIdentity(_ => AgeIdentity.FromPassphrase("server"));
            return server.Main(stateMachine);
        }

        private static int RunRecipient(string name)
        {
            using var input = Console.OpenStandardInput();
            using var output = new StreamWriter(
                Console.OpenStandardOutput(),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true,
            };

            var request = ReadRecipientRequest(input);
            var encoding = request.encoding;
            var fileKey = request.fileKey;
            var data = Array.Empty<byte>();
            if (!AgePlugin.TryParseRecipient(encoding, out _, out data))
            {
                _ = AgePlugin.TryParseIdentity(encoding, out _, out data);
            }
            var mode = GetMode(data, name);
            var modeData = GetModeData(data);
            if (mode == "roundtrip")
                File.WriteAllBytes(modeData, fileKey);

            if (mode == "cleanup")
            {
                File.WriteAllText(
                    modeData,
                    Environment.CurrentDirectory + "\n" + Environment.ProcessId);
                output.Write("not a stanza\n");
                output.Flush();
                Thread.Sleep(Timeout.Infinite);
                return 0;
            }

            WriteGrease(output);
            ReadResponse(input, "unsupported");
            if (mode != "zero")
            {
                WriteLabels(output);
                ReadResponse(input, "ok");
            }

            if (mode == "error")
            {
                WriteStanza(output, "error", ["recipient", "0"], "peer failure");
                ReadResponse(input, "ok");
                return 0;
            }

            if (mode == "badindex")
            {
                WriteStanza(output, "recipient-stanza", ["1", "peer"], fileKey);
                ReadResponse(input, "ok");
                WriteStanza(output, "done");
                return 0;
            }

            if (mode == "ui")
            {
                WriteStanza(output, "msg", [], "working");
                ReadResponse(input, "ok");
                WriteStanza(output, "request-secret", [], "pin");
                ReadResponse(input, "ok");
                WriteStanza(
                    output,
                    "confirm",
                    [AgeBase64.Encode("yes"u8), AgeBase64.Encode("no"u8)],
                    "continue");
                ReadResponse(input, "ok");
            }
            else if (mode == "fail")
            {
                WriteStanza(output, "msg", [], "working");
                ReadResponse(input, "fail");
                WriteStanza(output, "request-secret", [], "pin");
                ReadResponse(input, "fail");
                WriteStanza(
                    output,
                    "confirm",
                    [AgeBase64.Encode("yes"u8), AgeBase64.Encode("no"u8)],
                    "continue");
                ReadResponse(input, "fail");
            }

            if (mode == "multi")
            {
                WriteStanza(output, "recipient-stanza", ["0", "peer-a"], fileKey);
                ReadResponse(input, "ok");
                WriteStanza(output, "recipient-stanza", ["0", "peer-b"], fileKey);
                ReadResponse(input, "ok");
            }
            else if (mode != "zero")
            {
                WriteStanza(output, "recipient-stanza", ["0", "peer"], fileKey);
                ReadResponse(input, "ok");
            }

            WriteStanza(output, "done");
            return 0;
        }

        private static int RunIdentity(string name)
        {
            using var input = Console.OpenStandardInput();
            using var output = new StreamWriter(
                Console.OpenStandardOutput(),
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true,
            };

            var request = ReadIdentityRequest(input);
            var encoding = request.encoding;
            var data = Array.Empty<byte>();
            _ = AgePlugin.TryParseIdentity(encoding, out _, out data);
            var mode = GetMode(data, name);
            var modeData = GetModeData(data);
            WriteGrease(output);
            ReadResponse(input, "unsupported");

            if (mode == "norecipient")
            {
                WriteStanza(output, "done");
                return 0;
            }

            if (mode == "badindex")
            {
                WriteStanza(output, "file-key", ["1"], new byte[16]);
                ReadResponse(input, "ok");
                WriteStanza(output, "done");
                return 0;
            }

            if (mode == "duplicate")
            {
                WriteStanza(output, "file-key", ["0"], new byte[16]);
                ReadResponse(input, "ok");
                WriteStanza(output, "file-key", ["0"], new byte[16]);
                ReadResponse(input, "ok");
                WriteStanza(output, "done");
                return 0;
            }

            var fileKey = mode == "roundtrip"
                ? File.ReadAllBytes(modeData)
                : new byte[16];
            WriteStanza(output, "file-key", ["0"], fileKey);
            ReadResponse(input, "ok");
            WriteStanza(output, "done");
            return 0;
        }

        private static (string encoding, byte[] fileKey) ReadRecipientRequest(Stream input)
        {
            var encoding = string.Empty;
            var fileKey = Array.Empty<byte>();
            while (true)
            {
                var stanza = AgePluginWire.Read(input);
                if (stanza.Type is "add-recipient" or "add-identity")
                    encoding = stanza.Args[0];
                else if (stanza.Type == "wrap-file-key")
                    fileKey = stanza.Body;
                else if (stanza.Type == "done")
                    return (encoding, fileKey);
            }
        }

        private static (string encoding, byte[] fileKey) ReadIdentityRequest(Stream input)
        {
            var encoding = string.Empty;
            var fileKey = Array.Empty<byte>();
            while (true)
            {
                var stanza = AgePluginWire.Read(input);
                if (stanza.Type == "add-identity")
                    encoding = stanza.Args[0];
                else if (stanza.Type == "recipient-stanza")
                    fileKey = stanza.Body;
                else if (stanza.Type == "done")
                    return (encoding, fileKey);
            }
        }

        private static void ReadResponse(Stream input, string expectedType)
        {
            var response = AgePluginWire.Read(input);
            if (!string.Equals(response.Type, expectedType, StringComparison.Ordinal))
                throw new InvalidOperationException("Unexpected peer response.");
        }

        private static void WriteGrease(TextWriter output)
        {
            WriteStanza(output, "grease-peer", ["grease"], "grease");
        }

        private static void WriteLabels(TextWriter output)
        {
            WriteStanza(output, "labels", ["test-label"], string.Empty);
        }

        private static void WriteStanza(TextWriter output, string type)
        {
            AgePluginWire.Write(output, new Stanza(type, [], []));
        }

        private static void WriteStanza(
            TextWriter output,
            string type,
            string[] args,
            string? textBody)
        {
            AgePluginWire.Write(
                output,
                new Stanza(type, args, Encoding.UTF8.GetBytes(textBody ?? string.Empty)));
        }

        private static void WriteStanza(
            TextWriter output,
            string type,
            string[] args,
            byte[] body)
        {
            AgePluginWire.Write(output, new Stanza(type, args, body));
        }

        private static string GetMode(byte[] data, string fallback)
        {
            var value = Encoding.UTF8.GetString(data);
            if (value.Length == 0)
                return fallback;

            var separator = value.IndexOf('|', StringComparison.Ordinal);
            return separator < 0 ? value : value[..separator];
        }

        private static string GetModeData(byte[] data)
        {
            var value = Encoding.UTF8.GetString(data);
            var separator = value.IndexOf('|', StringComparison.Ordinal);
            return separator < 0 ? string.Empty : value[(separator + 1)..];
        }

        private static string GetPluginName()
        {
            var path = Environment.ProcessPath ??
                Environment.GetCommandLineArgs().FirstOrDefault() ??
                string.Empty;
            var name = Path.GetFileNameWithoutExtension(path);
            const string prefix = "age-plugin-";
            return name.StartsWith(prefix, StringComparison.Ordinal)
                ? name[prefix.Length..]
                : name;
        }
    }
}
