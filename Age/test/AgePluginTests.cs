using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgePluginTests
    {
        [Fact]
        public void Encodings_RoundTrip_And_Reject_Path_Separators()
        {
            var recipientData = new byte[] { 1, 2, 3, 4 };
            var recipient = AgePlugin.EncodeRecipient("MixedCase", recipientData);
            var identity = AgePlugin.EncodeIdentity("MixedCase", recipientData);

            Assert.StartsWith("age1mixedcase1", recipient, StringComparison.Ordinal);
            Assert.StartsWith("AGE-PLUGIN-MIXEDCASE-1", identity, StringComparison.Ordinal);
            Assert.True(AgePlugin.TryParseRecipient(
                recipient,
                out var recipientName,
                out var parsedRecipient));
            Assert.Equal("mixedcase", recipientName);
            Assert.Equal(recipientData, parsedRecipient);
            Assert.True(AgePlugin.TryParseIdentity(
                identity,
                out var identityName,
                out var parsedIdentity));
            Assert.Equal("mixedcase", identityName);
            Assert.Equal(recipientData, parsedIdentity);

            Assert.Empty(AgePlugin.EncodeRecipient("../escape", []));
            Assert.Empty(AgePlugin.EncodeIdentity("bad\\name", []));
            Assert.Throws<FormatException>(() => AgePlugin.ParseRecipient(
                AgePlugin.EncodeRecipient("../escape", [])));
            Assert.Throws<FormatException>(() => AgePlugin.ParseIdentity(
                AgePlugin.EncodeIdentity("bad/name", [])));
        }

        [Fact]
        public void Plugin_Recipient_And_Identity_RoundTrip_Through_AgeFile()
        {
            var directory = CreatePeerDirectory("roundtrip");
            try
            {
                var keyPath = Path.Combine(directory, "file-key");
                var options = new AgePluginClientOptions { PluginDirectory = directory };
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("roundtrip", PluginData("roundtrip", keyPath)),
                    options: options);
                var identity = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("roundtrip", PluginData("roundtrip", keyPath)),
                    options: options);
                var plaintext = CreatePlaintext();

                using var input = new MemoryStream(plaintext);
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(input, encrypted, [recipient]);
                encrypted.Position = 0;
                using var output = new MemoryStream();
                AgeFile.Decrypt(encrypted, output, [identity]);

                Assert.Equal(plaintext, output.ToArray());
                Assert.Equal(["test-label"], recipient.Labels);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Encrypt_Rejects_Plugin_Recipient_With_Different_Labels()
        {
            var directory = CreatePeerDirectory("roundtrip");
            try
            {
                var keyPath = Path.Combine(directory, "file-key");
                var options = new AgePluginClientOptions { PluginDirectory = directory };
                var plugin = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("roundtrip", PluginData("roundtrip", keyPath)),
                    options: options);
                var x25519 = AgeKey.CreateX25519();
                var classic = AgeRecipient.FromPublicKey(x25519.PublicKey);

                var pluginFirst = Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                    new MemoryStream("mixed recipients"u8.ToArray()),
                    new MemoryStream(),
                    [plugin, classic]));
                var classicFirst = Assert.Throws<ArgumentException>(() => AgeFile.Encrypt(
                    new MemoryStream("mixed recipients"u8.ToArray()),
                    new MemoryStream(),
                    [classic, plugin]));

                Assert.Contains("different encryption labels", pluginFirst.Message, StringComparison.Ordinal);
                Assert.Contains("different encryption labels", classicFirst.Message, StringComparison.Ordinal);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Identity_Can_Be_Used_As_A_Recipient()
        {
            var directory = CreatePeerDirectory("roundtrip");
            try
            {
                var keyPath = Path.Combine(directory, "file-key");
                var options = new AgePluginClientOptions { PluginDirectory = directory };
                var identity = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("roundtrip", PluginData("roundtrip", keyPath)),
                    options: options);
                var recipient = identity.Recipient();
                Assert.Equal("<identity-based recipient>", recipient.ToString());
                Assert.DoesNotContain(identity.Encoding, identity.ToString(), StringComparison.Ordinal);
                var plaintext = CreatePlaintext();

                using var input = new MemoryStream(plaintext);
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(input, encrypted, [recipient]);
                encrypted.Position = 0;
                using var output = new MemoryStream();
                AgeFile.Decrypt(encrypted, output, [identity]);

                Assert.Equal(plaintext, output.ToArray());
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Missing_Plugin_Is_A_Typed_Process_Error()
        {
            var directory = Directory.CreateTempSubdirectory("age-plugin-missing-").FullName;
            try
            {
                var options = new AgePluginClientOptions { PluginDirectory = directory };
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("missing", []),
                    options: options);

                var exception = Assert.Throws<AgePluginNotFoundException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
                Assert.Equal("missing", exception.PluginName);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Zero_Recipient_Stanzas_Are_Rejected()
        {
            var directory = CreatePeerDirectory("zero");
            try
            {
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("zero", PluginData("zero")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                Assert.Throws<AgePluginProtocolException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Duplicate_And_Bad_Indexes_Are_Protocol_Errors()
        {
            var directory = CreatePeerDirectory("duplicate", "badindex");
            try
            {
                var key = AgeKey.CreateX25519();
                using var input = new MemoryStream(CreatePlaintext());
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(
                    input,
                    encrypted,
                    [AgeRecipient.FromPublicKey(key.PublicKey)]);

                var duplicate = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("duplicate", PluginData("duplicate")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });
                encrypted.Position = 0;
                Assert.Throws<AgePluginProtocolException>(
                    () => AgeFile.Decrypt(encrypted, new MemoryStream(), [duplicate]));

                var badIndex = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("badindex", PluginData("badindex")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });
                encrypted.Position = 0;
                Assert.Throws<AgePluginProtocolException>(
                    () => AgeFile.Decrypt(encrypted, new MemoryStream(), [badIndex]));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void NoMatch_Is_Distinct_From_Protocol_Failure()
        {
            var directory = CreatePeerDirectory("norecipient");
            try
            {
                var key = AgeKey.CreateX25519();
                using var input = new MemoryStream(CreatePlaintext());
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(
                    input,
                    encrypted,
                    [AgeRecipient.FromPublicKey(key.PublicKey)]);
                encrypted.Position = 0;

                var identity = new AgePluginIdentity(
                    AgePlugin.EncodeIdentity("norecipient", PluginData("norecipient")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });
                var exception = Assert.Throws<AgeNoIdentityMatchException>(
                    () => AgeFile.Decrypt(encrypted, new MemoryStream(), [identity]));
                var noMatch = Assert.IsType<AgePluginNoMatchException>(
                    Assert.Single(exception.Errors));

                Assert.Equal(["X25519"], exception.StanzaTypes);
                Assert.Equal("norecipient", noMatch.PluginName);
                Assert.Contains("X25519", noMatch.StanzaTypes);
                Assert.IsNotType<AgePluginProtocolException>(noMatch);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Recipient_Rejects_A_Bad_Index()
        {
            var directory = CreatePeerDirectory("badindex");
            try
            {
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("badindex", PluginData("badindex")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                Assert.Throws<AgePluginProtocolException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Recipient_Can_Return_Multiple_Stanzas()
        {
            var directory = CreatePeerDirectory("multi");
            try
            {
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("multi", PluginData("multi")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                var result = recipient.WrapWithLabels(RandomNumberGenerator.GetBytes(16));

                Assert.Equal(2, result.Stanzas.Count);
                Assert.Equal(["peer-a", "peer-b"], result.Stanzas.Select(stanza => stanza.Type));
                Assert.Equal(["test-label"], result.Labels);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Grease_Labels_And_Ui_Requests_Are_Handled()
        {
            var directory = CreatePeerDirectory("ui");
            try
            {
                var messages = new List<string>();
                var prompts = new List<string>();
                var confirmations = new List<(string yes, string no)>();
                var ui = new AgePluginClientUI
                {
                    DisplayMessage = (name, message) => messages.Add(message),
                    RequestValue = (name, prompt, secret) =>
                    {
                        prompts.Add(prompt + (secret ? ":secret" : ":public"));
                        return "value";
                    },
                    Confirm = (name, prompt, yes, no) =>
                    {
                        confirmations.Add((yes, no));
                        return true;
                    },
                };
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("ui", PluginData("ui")),
                    ui,
                    new AgePluginClientOptions { PluginDirectory = directory });

                var result = recipient.WrapWithLabels(RandomNumberGenerator.GetBytes(16));

                Assert.Single(result.Stanzas);
                Assert.Equal(["test-label"], result.Labels);
                Assert.Equal(["working"], messages);
                Assert.Equal(["pin:secret"], prompts);
                Assert.Equal([("yes", "no")], confirmations);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Process_Is_Killed_And_Uses_A_NonClient_Working_Directory()
        {
            var directory = CreatePeerDirectory("cleanup");
            try
            {
                var marker = Path.Combine(directory, "marker");
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("cleanup", PluginData("cleanup", marker)),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                Assert.Throws<AgePluginProtocolException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
                var values = File.ReadAllLines(marker);
                var workingDirectory = values[0];
                var processId = int.Parse(values[1], System.Globalization.CultureInfo.InvariantCulture);

                Assert.NotEqual(
                    Path.GetFullPath(Environment.CurrentDirectory),
                    Path.GetFullPath(workingDirectory));
                Assert.True(WaitForProcessExit(processId, TimeSpan.FromSeconds(5)));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Missing_Ui_Callbacks_Are_Reported_As_Fail()
        {
            var directory = CreatePeerDirectory("fail");
            try
            {
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("fail", PluginData("fail")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                var result = recipient.WrapWithLabels(RandomNumberGenerator.GetBytes(16));

                Assert.Single(result.Stanzas);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Fact]
        public void Plugin_Error_Is_Acknowledged_And_Reported()
        {
            var directory = CreatePeerDirectory("error");
            try
            {
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("error", PluginData("error")),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                var exception = Assert.Throws<AgePluginException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
                Assert.Contains("peer failure", exception.Message, StringComparison.Ordinal);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        private static byte[] PluginData(string mode, string? data = null)
        {
            var value = data is null ? mode : mode + "|" + data;
            return Encoding.UTF8.GetBytes(value);
        }

        private static byte[] CreatePlaintext()
        {
            var plaintext = new byte[(64 * 1024) + 23];
            Random.Shared.NextBytes(plaintext);
            return plaintext;
        }

        private static string CreatePeerDirectory(params string[] names)
        {
            var directory = Directory.CreateTempSubdirectory("age-plugin-test-").FullName;
            var source = Path.Combine(AppContext.BaseDirectory, "Neotales.Age.Tests");
            if (OperatingSystem.IsWindows())
                source += ".exe";

            if (OperatingSystem.IsWindows())
                CopyPeerOutput(directory);

            foreach (var name in names)
            {
                var suffix = OperatingSystem.IsWindows() ? ".exe" : string.Empty;
                var target = Path.Combine(directory, "age-plugin-" + name + suffix);
                if (OperatingSystem.IsWindows())
                {
                    File.Copy(source, target, overwrite: true);
                    Assert.True(File.Exists(target));
                    Assert.True(File.Exists(Path.Combine(directory, "Neotales.Age.Tests.dll")));
                    Assert.True(File.Exists(Path.Combine(directory, "Neotales.Age.Tests.runtimeconfig.json")));
                    continue;
                }

                try
                {
                    Directory.CreateSymbolicLink(target, source);
                }
                catch (Exception exception) when (
                    exception is IOException or
                    UnauthorizedAccessException or
                    PlatformNotSupportedException)
                {
                    CopyPeerOutput(directory);
                    File.Copy(source, target, overwrite: true);
                }
            }

            return directory;
        }

        private static void CopyPeerOutput(string directory)
        {
            foreach (var file in Directory.EnumerateFiles(AppContext.BaseDirectory))
            {
                var destination = Path.Combine(directory, Path.GetFileName(file));
                File.Copy(file, destination, overwrite: true);
            }
        }

        private static bool WaitForProcessExit(int processId, TimeSpan timeout)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    using var process = Process.GetProcessById(processId);
                    if (process.HasExited)
                        return true;
                }
                catch (ArgumentException)
                {
                    return true;
                }

                Thread.Sleep(25);
            }

            return false;
        }
    }
}
