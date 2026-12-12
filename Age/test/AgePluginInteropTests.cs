using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class AgePluginInteropTests
    {
        /// <summary>
        /// Where the reference <c>age</c> tool and its plugin executables are looked for.
        /// </summary>
        /// <remarks>
        /// An environment variable rather than a hard coded absolute path, so the oracle
        /// can live wherever a machine keeps its tools and nothing in this repository
        /// names a path that belongs to one machine. The default is under the temporary
        /// directory, which is where an unpacked release archive goes. A test that finds
        /// nothing here skips with a reason rather than failing, because the oracle is an
        /// external tool and not part of the build.
        /// </remarks>
        private static readonly string oracleDirectory =
            Environment.GetEnvironmentVariable("NEOTALES_AGE_ORACLE_DIRECTORY")
            ?? Path.Combine(Path.GetTempPath(), "age-cli", "age");

        private const string ClassicTagRecipient =
            "age1tag1qwe0kafsjrar4txm6heqnhpfuggzr0gvznz7fvygxrlq90u5mq2pysxtw6h";

        private const string HybridTagRecipient =
            "age1tagpq14h4z7cks9sxftfc8tq4xektt4854ur9rv76tvujdvtzk2fmyywkvh9z2emz3x4epvhz7qdt2v7uksyyq" +
            "2cdzf3k04ny0g5sc3u4heqh3r9v4cnwhfjw0a2azpgmnk9xk02wvywt5szcq6q3jvwsjxvkn3tsk52vqjczdcvc398" +
            "ym4j6cvqas4w99gkgt7ur3fmt4g873phr23tgxw3f7wgsz9zxz7m8cp27vpq3h5vc8nssjemtr2etmtmqkg4fzn2u9" +
            "x9zvtysuya5yrytgx482ftx9864h8a6pprarxd3d0qe8nw2at5ekg3tsahtef7kawasxjamyckw2ans6v933vuypcf" +
            "rra32f89r2v72mka9hhc55s49xe2khfsq7w9r2zynuzfx4fg6v7jjncsc87rw2yy8qp8hr27edus6zw5xd6m3hax2n" +
            "xhl2dys9792z3wp5c034sfkrxe86guj7pfdh7sytzrufl9euhuhyf9w6c7z2nwf7v5v8f2s4gplgvfx4jj4le22k2q" +
            "n242qkqkcwx7llfyrct7jm2wcv0ytypeh6h93ezgtd7q6zr428qze3dec5jxlc5xxjetyephp42fljft3s02p0570k" +
            "jwyfeyjcnks2vglkvyus5g9l4z6m0gf8wu22ygfm40028txwjlxvvgnn7c36z783c6tmc9k5nef8nucj6u3ustff5v" +
            "htnzhnscsvsz79wzrkv3sujtntx4wezucy6lp49flmnyydn3khk2xsesw0ekn4u44nzqw2g2rjyrrl7crshlzttgpe" +
            "0jvqycjzp9kmtz23t3yu0w9j4n344nnrf88k2jqqfpjxte38pcn0epr879pqsuvajxrkmsas89pvfrzwcewneujn08" +
            "guj5pvvrtn5hzzg2y6u4wwjqqxx4x8w65yc4dchf750dft8kgcttt2f6j0j5v8s7tkaua78tte7artdfar544vl0ra" +
            "u79h95mc4ghp887z82s6rq93txpkvan86n963kagqkldngnkjcn28zdrh38vdxj002zqs9mx7zjvg3ynzdfhfakkyn" +
            "t9fyqpaxpsdrsqrycuhw5ykwgjz6wldef7xtu6p689234hstxe7v8e5422f2dy8ystn57z3fvy9yfrm4t3lye6ejk5" +
            "n6x8zqexmql7lx965xcxuuy38xzyt8j9qprnwgfqgx54l4tnjdpzdde6xgmwtnpkfwvyr7rkgnavvjn6a3e56wtvjx" +
            "3evmhjjxvukpq5zqrj0s4sntkz3yeszs5dty8q0q6m7dgp6mjpvaer0c4343g72eycfqzkjupeaemh0n8e935hqs8f" +
            "h3jgk7fzyxctzuqlx6d2q9jaf8r9wu4sjxj5w6ppw7m9c3hxrzpcv2uek3kxnndgf2hd99q9v2ux8pjkv29ntslvnv" +
            "hy09dvcy9578rt89gf4cj4cu79zjxtlj3dpct6rjme02zj3qspsade96njkkufu9zuq2lk3qwvddpxjkqm2hnpqwck" +
            "54zug7ctvkgvk325lwkg4q5rf73zkgys5e9y8jqc96ntdyl4r78lgtw4k5uljk5ttf46s3gc0rq0jwmddnxt875tww" +
            "q92505zh3zkse5ag2dhjjxyfzkn7xv3j0kv9r3jzpvgep8fq6z8mar509u4fvnhvthp2ah0r45lsyq0mm6fwkcs30v" +
            "8k9wzvgt6uvcty6qsjvarjs3htym69zu43m4jd3k4tllrr8c05v6p6spuhup4hkk2p9fp9lxafe3pntcn4nk83gzhj" +
            "jpcjwyg7jcyz5uancu0fakgz27up7ymzp2xv3sqyqewkkqynskw9qkvysrncxj0cy7dt6q8dsseuwmc2urfmcvkykf" +
            "82wfa54t85hqx8gywhmhzunm2x0d66a4pwl0xl78fhkces5dpq8pfnp35m5a3u8vdam64zx5s5x9cmnrx3zr066f4f" +
            "8hlecqnq2fd5quw79ljg3q5nvs6ggmm4gkc";

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Unit)]
        [Fact]
        public void Disposing_A_Plugin_Interrupts_It_Before_Killing_It()
        {
            Assert.SkipWhen(
                OperatingSystem.IsWindows(),
                "The plugin SIGINT test requires a Unix platform.");

            var directory = Directory.CreateTempSubdirectory("age-plugin-interop-").FullName;
            try
            {
                var marker = Path.Combine(directory, "cleanup-marker");
                CreateSigintPlugin(directory, marker);
                var recipient = new AgePluginRecipient(
                    AgePlugin.EncodeRecipient("sigint", []),
                    options: new AgePluginClientOptions { PluginDirectory = directory });

                Assert.Throws<AgePluginProtocolException>(
                    () => recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
                Assert.True(File.Exists(marker), "The plugin did not run its SIGINT cleanup handler.");
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public async Task PluginPq_Interoperates_With_The_Age_Cli()
        {
            var age = Path.Combine(oracleDirectory, "age");
            var ageKeygen = Path.Combine(oracleDirectory, "age-keygen");
            var agePluginPq = Path.Combine(oracleDirectory, "age-plugin-pq");
            Assert.SkipWhen(
                !File.Exists(age) || !File.Exists(ageKeygen) || !File.Exists(agePluginPq),
                "The age plugin interoperability oracle is not available.");

            var directory = Directory.CreateTempSubdirectory("age-plugin-interop-").FullName;
            try
            {
                var keyPath = Path.Combine(directory, "key");
                var identityPath = Path.Combine(directory, "identity");
                var plainPath = Path.Combine(directory, "plain");
                var cipherPath = Path.Combine(directory, "cipher");
                var cliCipherPath = Path.Combine(directory, "cli-cipher");
                var decryptedPath = Path.Combine(directory, "decrypted");
                var plaintext = CreatePlaintext();
                await File.WriteAllBytesAsync(
                    plainPath,
                    plaintext,
                    TestContext.Current.CancellationToken);

                var keygen = await RunProcessAsync(
                    ageKeygen,
                    ["-pq", "-o", keyPath],
                    directory,
                    null);
                Assert.Equal(0, keygen.ExitCode);

                var recipientResult = await RunProcessAsync(
                    ageKeygen,
                    ["-y", keyPath],
                    directory,
                    null);
                Assert.Equal(0, recipientResult.ExitCode);
                var recipient = recipientResult.StandardOutput.Trim();

                var keyText = await File.ReadAllTextAsync(
                    keyPath,
                    TestContext.Current.CancellationToken);
                var identityResult = await RunProcessAsync(
                    agePluginPq,
                    ["-identity", "-o", identityPath],
                    directory,
                    keyText);
                Assert.Equal(0, identityResult.ExitCode);
                var identity = (await File.ReadAllTextAsync(
                    identityPath,
                    TestContext.Current.CancellationToken)).Trim();

                var options = new AgePluginClientOptions
                {
                    PluginDirectory = oracleDirectory,
                };
                var pluginRecipient = new AgePluginRecipient(recipient, options: options);
                using (var input = File.OpenRead(plainPath))
                using (var output = File.Create(cipherPath))
                {
                    AgeFile.Encrypt(input, output, [pluginRecipient]);
                }

                var cliDecrypt = await RunProcessAsync(
                    age,
                    ["--decrypt", "-i", identityPath, "-o", decryptedPath, cipherPath],
                    directory,
                    null,
                    oracleDirectory);
                Assert.True(
                    cliDecrypt.ExitCode == 0,
                    cliDecrypt.StandardError);
                var decrypted = await File.ReadAllBytesAsync(
                    decryptedPath,
                    TestContext.Current.CancellationToken);
                Assert.Equal(plaintext, decrypted);

                var cliEncrypt = await RunProcessAsync(
                    age,
                    ["--encrypt", "-r", recipient, "-o", cliCipherPath, plainPath],
                    directory,
                    null);
                Assert.Equal(0, cliEncrypt.ExitCode);

                var pluginIdentity = new AgePluginIdentity(identity, options: options);
                using (var input = File.OpenRead(cliCipherPath))
                using (var output = new MemoryStream())
                {
                    AgeFile.Decrypt(input, output, [pluginIdentity]);
                    Assert.Equal(plaintext, output.ToArray());
                }
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void ClassicTag_Interoperates_With_The_Age_Plugin()
        {
            SkipWhenTagOracleUnavailable();
            var options = new AgePluginClientOptions
            {
                PluginDirectory = oracleDirectory,
            };
            var recipient = new AgePluginRecipient(ClassicTagRecipient, options: options);

            var stanza = Assert.Single(recipient.Wrap(RandomNumberGenerator.GetBytes(16)));
            var tag = AgeBase64.Decode(stanza.Args[0]);
            var encapsulatedKey = AgeBase64.Decode(stanza.Args[1]);

            Assert.Equal(2, stanza.Args.Length);
            Assert.Equal("p256tag", stanza.Type);
            Assert.Equal(4, tag.Length);
            Assert.Equal(65, encapsulatedKey.Length);
            Assert.Equal(32, stanza.Body.Length);
        }

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void HybridTag_Interoperates_With_The_Age_Plugin()
        {
            SkipWhenTagOracleUnavailable();
            var options = new AgePluginClientOptions
            {
                PluginDirectory = oracleDirectory,
            };
            var recipient = new AgePluginRecipient(HybridTagRecipient, options: options);
            IAgeRecipientWithLabels labeledRecipient = recipient;

            var stanza = Assert.Single(labeledRecipient.WrapWithLabels(
                RandomNumberGenerator.GetBytes(16),
                out var labels));
            var tag = AgeBase64.Decode(stanza.Args[0]);
            var encapsulatedKey = AgeBase64.Decode(stanza.Args[1]);

            Assert.Equal(2, stanza.Args.Length);
            Assert.Equal("mlkem768p256tag", stanza.Type);
            Assert.Equal(["postquantum"], labels);
            Assert.Equal(4, tag.Length);
            Assert.Equal(1153, encapsulatedKey.Length);
            Assert.Equal(32, stanza.Body.Length);
        }

        private static void SkipWhenTagOracleUnavailable()
        {
            var age = Path.Combine(oracleDirectory, "age");
            var agePluginTag = Path.Combine(oracleDirectory, "age-plugin-tag");
            var agePluginTagPq = Path.Combine(oracleDirectory, "age-plugin-tagpq");
            Assert.SkipWhen(
                !File.Exists(age) ||
                !File.Exists(agePluginTag) ||
                !File.Exists(agePluginTagPq),
                "The age tag plugin interoperability oracle is not available.");
        }

        private static void CreateSigintPlugin(string directory, string marker)
        {
            var pluginPath = Path.Combine(directory, "age-plugin-sigint");
            var quotedMarker = QuoteShell(marker);
            var script =
                "#!/bin/sh\n" +
                "cleanup()\n" +
                "{\n" +
                "    printf '%s\\n' \"$$\" > " + quotedMarker + "\n" +
                "    exit 0\n" +
                "}\n" +
                "trap cleanup INT\n" +
                "printf 'not a stanza\\n'\n" +
                "while :; do sleep 1; done\n";
            File.WriteAllText(pluginPath, script, new UTF8Encoding(false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    pluginPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        private static string QuoteShell(string value)
        {
            return "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";
        }

        private static byte[] CreatePlaintext()
        {
            var plaintext = new byte[(64 * 1024) + 29];
            Random.Shared.NextBytes(plaintext);
            return plaintext;
        }

        private static async Task<ProcessResult> RunProcessAsync(
            string fileName,
            IReadOnlyList<string> arguments,
            string workingDirectory,
            string? standardInput,
            string? pathPrefix = null)
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = fileName,
                WorkingDirectory = workingDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = standardInput is not null,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            foreach (var argument in arguments)
                startInfo.ArgumentList.Add(argument);

            if (pathPrefix is not null)
            {
                var path = startInfo.Environment.TryGetValue("PATH", out var existingPath)
                    ? existingPath
                    : string.Empty;
                startInfo.Environment["PATH"] = pathPrefix + Path.PathSeparator + path;
            }

            using var process = new Process { StartInfo = startInfo };
            Assert.True(process.Start());
            var cancellationToken = TestContext.Current.CancellationToken;
            var standardOutput = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var standardError = process.StandardError.ReadToEndAsync(cancellationToken);
            if (standardInput is not null)
            {
                await process.StandardInput.WriteAsync(standardInput, cancellationToken);
                process.StandardInput.Close();
            }

            await process.WaitForExitAsync(cancellationToken);
            return new ProcessResult(
                process.ExitCode,
                await standardOutput,
                await standardError);
        }

        private sealed record ProcessResult(
            int ExitCode,
            string StandardOutput,
            string StandardError);
    }
}
