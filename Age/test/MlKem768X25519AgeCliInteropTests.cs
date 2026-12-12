using System.Diagnostics;
using System.Text;

namespace Neotales.Age.Tests
{

    public sealed class MlKem768X25519AgeCliInteropTests
    {
        /// <summary>
        /// Where the reference <c>age</c> binaries are looked for.
        /// </summary>
        /// <remarks>
        /// An environment variable rather than a hard coded absolute path, so nothing
        /// in this repository names a path that belongs to one machine, and so the
        /// oracle can be the version the interop lane pinned. The default is under the
        /// temporary directory, which is where an unpacked release archive goes.
        /// </remarks>
        private static readonly string oracleDirectory =
            Environment.GetEnvironmentVariable("NEOTALES_AGE_ORACLE_DIRECTORY")
            ?? Path.Combine(Path.GetTempPath(), "age-cli", "age");

        private static string AgeBinary => Path.Combine(oracleDirectory, "age");

        private static string AgeKeygenBinary => Path.Combine(oracleDirectory, "age-keygen");

        [Trait(AgeTestTraits.Kind, AgeTestTraits.Interop)]
        [Fact]
        public void Cli_Interop_Works_In_Both_Directions_And_With_Keygen_Y()
        {
            AgeTestCapabilities.RequireMlKem();
            if (!File.Exists(AgeBinary) || !File.Exists(AgeKeygenBinary))
            {
                Assert.Skip(
                    "The pinned reference age binaries are not present in the oracle directory, "
                    + "so this lane has not run rather than having passed.");
            }

            var directory = CreateTempDirectory();
            try
            {
                var identityPath = Path.Combine(directory, "identity.txt");
                var recipientsPath = Path.Combine(directory, "recipients.txt");
                var plaintextPath = Path.Combine(directory, "plaintext.txt");
                var libraryEncryptedPath = Path.Combine(directory, "library.age");
                var libraryDecryptedPath = Path.Combine(directory, "library.out");
                var cliEncryptedPath = Path.Combine(directory, "cli.age");
                var cliDecryptedPath = Path.Combine(directory, "cli.out");
                var plaintext = Encoding.UTF8.GetBytes("age CLI hybrid interop\n");

                File.WriteAllBytes(plaintextPath, plaintext);
                Run(AgeKeygenBinary, "-pq", "-o", identityPath);
                var identityText = File.ReadAllLines(identityPath)
                    .Single(static line => line.StartsWith(
                        "AGE-SECRET-KEY-PQ-1",
                        StringComparison.Ordinal));
                var identity = MlKem768X25519AgeIdentity.Parse(identityText);
                var recipient = identity.Recipient();

                Run(AgeKeygenBinary, "-y", "-o", recipientsPath, identityPath);
                Assert.Equal(recipient.PublicKey, File.ReadAllText(recipientsPath).Trim());

                AgeFile.EncryptFile(plaintextPath, libraryEncryptedPath, [recipient]);
                Run(
                    AgeBinary,
                    "--decrypt",
                    "--identity",
                    identityPath,
                    "--output",
                    libraryDecryptedPath,
                    libraryEncryptedPath);
                Assert.Equal(plaintext, File.ReadAllBytes(libraryDecryptedPath));

                Run(
                    AgeBinary,
                    "--encrypt",
                    "--recipient",
                    recipient.PublicKey,
                    "--output",
                    cliEncryptedPath,
                    plaintextPath);
                AgeFile.DecryptFile(cliEncryptedPath, cliDecryptedPath, [identity]);
                Assert.Equal(plaintext, File.ReadAllBytes(cliDecryptedPath));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        private static string CreateTempDirectory()
        {
            return Directory.CreateDirectory(Path.Combine(
                Path.GetTempPath(),
                "neotales-age-pq-cli-" + Guid.NewGuid().ToString("N"))).FullName;
        }

        private static void Run(string fileName, params string[] arguments)
        {
            var startInfo = new ProcessStartInfo(fileName)
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            };
            foreach (var argument in arguments)
            {
                startInfo.ArgumentList.Add(argument);
            }

            using var process = Process.Start(startInfo)
                ?? throw new InvalidOperationException($"Could not start {fileName}.");
            var standardOutput = process.StandardOutput.ReadToEndAsync();
            var standardError = process.StandardError.ReadToEndAsync();
            process.WaitForExit();
            var output = standardOutput.GetAwaiter().GetResult();
            var error = standardError.GetAwaiter().GetResult();

            Assert.True(
                process.ExitCode == 0,
                $"{fileName} exited with {process.ExitCode}.{Environment.NewLine}{error}{output}");
        }
    }
}
