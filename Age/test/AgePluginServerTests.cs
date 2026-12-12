using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgePluginServerTests
    {
        [Fact]
        public void Existing_Client_RoundTrips_Through_The_Server()
        {
            Assert.SkipWhen(
                OperatingSystem.IsWindows(),
                "The test server uses a POSIX launcher script.");

            var directory = Directory.CreateTempSubdirectory("age-plugin-server-");
            try
            {
                CreateServerLauncher(directory.FullName);
                var options = new AgePluginClientOptions
                {
                    PluginDirectory = directory.FullName,
                };
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("server", []),
                    options: options);
                var identity = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("server", []),
                    options: options);
                var fileKey = CreateFileKey(42);

                var wrapped = recipient.WrapWithLabels(fileKey);
                var unwrapped = identity.Unwrap(wrapped.Stanzas);

                Assert.Single(wrapped.Stanzas);
                Assert.Equal(fileKey, unwrapped);
            }
            finally
            {
                Directory.Delete(directory.FullName, recursive: true);
            }
        }

        [Fact]
        public void Recipient_StateMachine_Uses_Indexes_Labels_And_Ignores_Grease()
        {
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new LabeledRecipient(["test-label"]));
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", Encoding.UTF8.GetBytes("one"))],
                    []),
                new Stanza("grease-peer", ["unknown", "argument"], [1, 2, 3]),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("extension-labels", [], []),
                new Stanza("wrap-file-key", [], CreateFileKey(2)),
                new Stanza("done", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []));

            var result = Run(server, input, server.RecipientV1);
            var output = ReadOutput(result.Output);

            Assert.Equal(0, result.Code);
            var recipientStanzas = output
                .Where(stanza => stanza.Type == "recipient-stanza")
                .ToArray();
            Assert.Equal(2, recipientStanzas.Length);
            Assert.Equal("0", recipientStanzas[0].Args[0]);
            Assert.Equal("1", recipientStanzas[1].Args[0]);
            Assert.Equal(["test-label"], Single(output, "labels").Args);
            Assert.Contains("grease-", result.Output, StringComparison.Ordinal);
            Assert.DoesNotContain("secret", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void Recipient_Uses_A_Labeled_Multiple_Stanza_Callback()
        {
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new MethodLabeledRecipient());
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("extension-labels", [], []),
                new Stanza("done", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("ok", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []));

            var result = Run(server, input, server.RecipientV1);
            var output = ReadOutput(result.Output);
            var recipientStanzas = output
                .Where(stanza => stanza.Type == "recipient-stanza")
                .ToArray();

            Assert.Equal(0, result.Code);
            Assert.Equal(2, recipientStanzas.Length);
            Assert.Equal(["method-label"], Single(output, "labels").Args);
        }

        [Fact]
        public void Recipient_StateMachine_Rejects_Known_Stanza_Arity()
        {
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new PlainRecipient());
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", ["extra"], CreateFileKey(1)),
                new Stanza("done", [], []));

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(1, result.Code);
            Assert.DoesNotContain("extra", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void Identity_StateMachine_Tracks_File_Indexes()
        {
            var server = new AgePluginServer("test");
            server.HandleIdentity(_ => new TestIdentity());
            var first = CreateFileKey(3);
            var second = CreateFileKey(4);
            var input = CreateStream(
                new Stanza(
                    "add-identity",
                    [AgePlugin.EncodeIdentity("test", [])],
                    []),
                new Stanza("grease-peer", [], []),
                new Stanza("recipient-stanza", ["0", "test"], first),
                new Stanza("recipient-stanza", ["1", "test"], second),
                new Stanza("done", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []));

            var result = Run(server, input, server.IdentityV1);
            var output = ReadOutput(result.Output);
            var fileKeys = output
                .Where(stanza => stanza.Type == "file-key")
                .ToArray();

            Assert.Equal(0, result.Code);
            Assert.Equal(2, fileKeys.Length);
            Assert.Equal("0", fileKeys[0].Args[0]);
            Assert.Equal("1", fileKeys[1].Args[0]);
            Assert.Equal(first, fileKeys[0].Body);
            Assert.Equal(second, fileKeys[1].Body);
        }

        [Fact]
        public void Identity_StateMachine_Tries_Multiple_Identities_And_Allows_No_Match()
        {
            var server = new AgePluginServer("test");
            server.HandleIdentity(data =>
                data.Length == 0 ? new NoMatchIdentity() : new TestIdentity());
            var fileKey = CreateFileKey(9);
            var input = CreateStream(
                new Stanza(
                    "add-identity",
                    [AgePlugin.EncodeIdentity("test", [])],
                    []),
                new Stanza(
                    "add-identity",
                    [AgePlugin.EncodeIdentity("test", Encoding.UTF8.GetBytes("match"))],
                    []),
                new Stanza("recipient-stanza", ["0", "test"], fileKey),
                new Stanza("done", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []));

            var result = Run(server, input, server.IdentityV1);
            var output = ReadOutput(result.Output);
            var fileKeys = output
                .Where(stanza => stanza.Type == "file-key")
                .ToArray();

            Assert.Equal(0, result.Code);
            Assert.Single(fileKeys);
            Assert.Equal(fileKey, fileKeys[0].Body);
        }

        [Fact]
        public void Identity_StateMachine_Rejects_Unexpected_Index()
        {
            var server = new AgePluginServer("test");
            server.HandleIdentity(_ => new TestIdentity());
            var input = CreateStream(
                new Stanza(
                    "add-identity",
                    [AgePlugin.EncodeIdentity("test", [])],
                    []),
                new Stanza("recipient-stanza", ["1", "test"], CreateFileKey(1)),
                new Stanza("done", [], []));

            var result = Run(server, input, server.IdentityV1);

            Assert.Equal(1, result.Code);
        }

        [Fact]
        public void Recipient_Labels_Must_Match_Across_Recipients()
        {
            const string secret = "recipient-secret-must-not-be-echoed";
            var server = new AgePluginServer("test");
            server.HandleRecipient(data =>
            {
                var value = Encoding.UTF8.GetString(data);
                return new LabeledRecipient([value == "one" ? "one" : secret]);
            });
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", Encoding.UTF8.GetBytes("one"))],
                    []),
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", Encoding.UTF8.GetBytes("two"))],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("done", [], []),
                new Stanza("ok", [], []));

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(3, result.Code);
            Assert.DoesNotContain(secret, result.Output, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void Recipient_Interaction_Requests_Are_Handled()
        {
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new InteractiveRecipient(server));
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("extension-labels", [], []),
                new Stanza("done", [], []),
                new Stanza("ok", [], []),
                new Stanza("ok", [], Encoding.UTF8.GetBytes("value")),
                new Stanza("ok", ["yes"], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []));

            var result = Run(server, input, server.RecipientV1);
            var recipient = Single(ReadOutput(result.Output), "recipient-stanza");

            Assert.Equal(0, result.Code);
            Assert.Equal(["value", "yes"], recipient.Args[2..]);
            Assert.Contains("-> msg", result.Output, StringComparison.Ordinal);
            Assert.Contains("-> request-secret", result.Output, StringComparison.Ordinal);
            Assert.Contains("-> confirm", result.Output, StringComparison.Ordinal);
        }

        [Fact]
        public void Recipient_Interaction_Failure_Can_Be_Handled()
        {
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new InteractiveRecipient(server, continueAfterFailure: true));
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("done", [], []),
                new Stanza("fail", [], []),
                new Stanza("fail", [], []),
                new Stanza("fail", [], []),
                new Stanza("unsupported", [], []),
                new Stanza("ok", [], []),
                new Stanza("unsupported", [], []));

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(0, result.Code);
            Assert.Single(
                ReadOutput(result.Output),
                stanza => stanza.Type == "recipient-stanza");
        }

        [Fact]
        public void Bad_Utf8_Interaction_Response_Is_A_Protocol_Failure()
        {
            const string secret = "utf8-secret-must-not-be-echoed";
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new RequestValueRecipient(server));
            var responseBody = Encoding.UTF8.GetBytes(secret).Concat([(byte)0xff]).ToArray();
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("done", [], []),
                new Stanza("ok", [], responseBody));

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(2, result.Code);
            Assert.DoesNotContain(secret, result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void Noncanonical_Base64_Is_Rejected_Without_Echoing_Input()
        {
            const string secret = "AGE-PLUGIN-SECRET-THIS-MUST-NOT-LEAK";
            var input = new MemoryStream(Encoding.ASCII.GetBytes(
                "-> add-recipient " + secret + "\nAB==\n\n"));
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new PlainRecipient());

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(1, result.Code);
            Assert.DoesNotContain(secret, result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void Oversized_Input_Is_Rejected()
        {
            var line = "-> add-recipient " + new string('a', (2 * 1024 * 1024) + 1) + "\n\n";
            var input = new MemoryStream(Encoding.ASCII.GetBytes(line));
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => new PlainRecipient());

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(1, result.Code);
        }

        [Fact]
        public void Callback_Secret_Is_Not_Protocol_Error_Text()
        {
            const string secret = "callback-secret-must-not-be-echoed";
            var server = new AgePluginServer("test");
            server.HandleRecipient(_ => throw new InvalidOperationException(secret));
            var input = CreateStream(
                new Stanza(
                    "add-recipient",
                    [AgePlugin.EncodeRecipient("test", [])],
                    []),
                new Stanza("wrap-file-key", [], CreateFileKey(1)),
                new Stanza("done", [], []),
                new Stanza("ok", [], []));

            var result = Run(server, input, server.RecipientV1);

            Assert.Equal(3, result.Code);
            Assert.DoesNotContain(secret, result.Output, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, result.Error, StringComparison.Ordinal);
        }

        private static void CreateServerLauncher(string directory)
        {
            if (OperatingSystem.IsWindows())
                return;

            var source = Path.Combine(AppContext.BaseDirectory, "Neotales.Age.Tests");
            var target = Path.Combine(directory, "age-plugin-server");
            var script =
                "#!/bin/sh\n" +
                "export NEOTALES_AGE_PLUGIN_SERVER=1\n" +
                "exec " + QuoteShell(source) + " \"$@\"\n";
            File.WriteAllText(target, script, new UTF8Encoding(false));
            var mode = UnixFileMode.UserRead |
                UnixFileMode.UserWrite |
                UnixFileMode.UserExecute;
            File.SetUnixFileMode(target, mode);
        }

        private static string QuoteShell(string value)
        {
            return "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        }

        private static ServerResult Run(
            AgePluginServer server,
            Stream input,
            Func<int> stateMachine)
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            server.SetIO(input, output, error);
            var code = stateMachine();
            return new ServerResult(code, output.ToString(), error.ToString());
        }

        private static MemoryStream CreateStream(params Stanza[] stanzas)
        {
            var stream = new MemoryStream();
            using (var writer = new StreamWriter(
                stream,
                Encoding.ASCII,
                bufferSize: 1024,
                leaveOpen: true))
            {
                foreach (var stanza in stanzas)
                    AgePluginWire.Write(writer, stanza);
            }

            stream.Position = 0;
            return stream;
        }

        private static IReadOnlyList<Stanza> ReadOutput(string value)
        {
            using var stream = new MemoryStream(Encoding.ASCII.GetBytes(value));
            var stanzas = new List<Stanza>();
            while (stream.Position < stream.Length)
                stanzas.Add(AgePluginWire.Read(stream));

            return stanzas;
        }

        private static Stanza Single(IEnumerable<Stanza> stanzas, string type)
        {
            return Assert.Single(stanzas, stanza => stanza.Type == type);
        }

        private static byte[] CreateFileKey(byte value)
        {
            return [.. Enumerable.Repeat(value, 16)];
        }

        private sealed record ServerResult(int Code, string Output, string Error);

        private class PlainRecipient : AgeRecipient
        {
            public override string Kind => "test";

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                return [new Stanza("test", [], fileKey)];
            }
        }

        private sealed class LabeledRecipient : PlainRecipient, IAgePluginServerRecipientLabels
        {
            public LabeledRecipient(IReadOnlyList<string> labels)
            {
                this.Labels = labels;
            }

            public override IReadOnlyList<string> Labels
            {
                get;
            }
        }

        private interface IAgeRecipientWithLabels
        {
            IReadOnlyList<Stanza> WrapWithLabels(
                byte[] fileKey,
                out IReadOnlyList<string> labels);
        }

        private sealed class MethodLabeledRecipient : PlainRecipient, IAgeRecipientWithLabels
        {
            public IReadOnlyList<Stanza> WrapWithLabels(
                byte[] fileKey,
                out IReadOnlyList<string> labels)
            {
                labels = ["method-label"];
                return
                [
                    new Stanza("first", [], fileKey),
                    new Stanza("second", [], []),
                ];
            }
        }

        private sealed class TestIdentity : AgeIdentity
        {
            public override string Kind => "test";

            public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
            {
                return stanzas.Count == 1 && stanzas[0].Type == "test"
                    ? [.. stanzas[0].Body]
                    : null;
            }
        }

        private sealed class NoMatchIdentity : AgeIdentity
        {
            public override string Kind => "test";

            public override byte[]? Unwrap(IReadOnlyList<Stanza> stanzas)
            {
                return null;
            }
        }

        private sealed class InteractiveRecipient : AgeRecipient
        {
            private readonly AgePluginServer server;
            private readonly bool continueAfterFailure;

            public InteractiveRecipient(
                AgePluginServer server,
                bool continueAfterFailure = false)
            {
                this.server = server;
                this.continueAfterFailure = continueAfterFailure;
            }

            public override string Kind => "test";

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                this.TryDisplay();
                var value = this.TryRequest();
                var confirmed = this.TryConfirm();
                return
                [
                    new Stanza(
                        "test",
                        [value ?? "none", confirmed ? "yes" : "no"],
                        fileKey),
                ];
            }

            private void TryDisplay()
            {
                try
                {
                    this.server.DisplayMessage("working");
                }
                catch (AgePluginServerInteractionException) when (this.continueAfterFailure)
                {
                }
            }

            private string? TryRequest()
            {
                try
                {
                    return this.server.RequestValue("pin", secret: true);
                }
                catch (AgePluginServerInteractionException) when (this.continueAfterFailure)
                {
                    return null;
                }
            }

            private bool TryConfirm()
            {
                try
                {
                    return this.server.Confirm("continue", "yes", "no");
                }
                catch (AgePluginServerInteractionException) when (this.continueAfterFailure)
                {
                    return false;
                }
            }
        }

        private sealed class RequestValueRecipient : AgeRecipient
        {
            private readonly AgePluginServer server;

            public RequestValueRecipient(AgePluginServer server)
            {
                this.server = server;
            }

            public override string Kind => "test";

            public override IReadOnlyList<Stanza> Wrap(byte[] fileKey)
            {
                this.server.RequestValue("enter a value", secret: false);
                return [new Stanza("test", [], fileKey)];
            }
        }
    }
}
