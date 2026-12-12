using System.Diagnostics;
using System.Security.Cryptography;

namespace Neotales.KeePass.Tests
{

    public class KeePassXcCliEndToEndTests
    {
        [Fact]
        [Trait(KeePassTestTraits.Kind, KeePassTestTraits.Interop)]
        public async Task KeePassXc_cli_edits_a_library_created_database()
        {
            Assert.SkipWhen(!KeePassXcCliIsAvailable(), "keepassxc-cli is not available on PATH.");

            var directory = Path.Combine(Path.GetTempPath(), "neotales-keepass-" + Guid.NewGuid());
            var databasePath = Path.Combine(directory, "interop.kdbx");
            var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            Directory.CreateDirectory(directory);

            try
            {
                var database = new KeePassDatabase();
                var entry = database.AddGroup("E2E").AddEntry("Original title");
                entry.UserName = "original-user";
                entry.Url = "https://original.example.test";
                entry.Set("Notes", "original notes");

                await using (var destination = File.Create(databasePath))
                {
                    await KdbxFile.SaveAsync(
                        database,
                        destination,
                        password.AsMemory(),
                        transformRounds: 10,
                        TestContext.Current.CancellationToken);
                }

                await RunKeePassXcAsync(databasePath, "E2E/Original title", password, TestContext.Current.CancellationToken);

                await using var source = File.OpenRead(databasePath);
                var loaded = await KdbxFile.LoadAsync(source, password.AsMemory(), TestContext.Current.CancellationToken);
                var updated = loaded.FindEntry(item => item.Title == "Updated title");

                Assert.NotNull(updated);
                Assert.Equal("updated-user", updated.UserName);
                Assert.Equal("https://updated.example.test", updated.Url);
                Assert.Equal("updated notes", updated.Get("Notes"));
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }

        private static bool KeePassXcCliIsAvailable()
        {
            try
            {
                using var process = Process.Start(new ProcessStartInfo("keepassxc-cli", "--version")
                {
                    RedirectStandardError = true,
                    RedirectStandardOutput = true,
                });
                return process is not null && process.WaitForExit(5_000) && process.ExitCode == 0;
            }
            catch
            {
                return false;
            }
        }

        private static async Task RunKeePassXcAsync(string databasePath, string entryPath, string password, CancellationToken cancellationToken)
        {
            var startInfo = new ProcessStartInfo("keepassxc-cli")
            {
                RedirectStandardInput = true,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
            };
            startInfo.ArgumentList.Add("edit");
            startInfo.ArgumentList.Add("--quiet");
            startInfo.ArgumentList.Add("--title");
            startInfo.ArgumentList.Add("Updated title");
            startInfo.ArgumentList.Add("--username");
            startInfo.ArgumentList.Add("updated-user");
            startInfo.ArgumentList.Add("--url");
            startInfo.ArgumentList.Add("https://updated.example.test");
            startInfo.ArgumentList.Add("--notes");
            startInfo.ArgumentList.Add("updated notes");
            startInfo.ArgumentList.Add(databasePath);
            startInfo.ArgumentList.Add(entryPath);

            using var process = Process.Start(startInfo)
                ?? throw new InvalidOperationException("Failed to start keepassxc-cli.");
            var standardError = process.StandardError.ReadToEndAsync(cancellationToken);
            var standardOutput = process.StandardOutput.ReadToEndAsync(cancellationToken);
            await process.StandardInput.WriteLineAsync(password);
            process.StandardInput.Close();

            try
            {
                await process.WaitForExitAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                throw;
            }

            await Task.WhenAll(standardError, standardOutput);
            Assert.Equal(0, process.ExitCode);
        }
    }
}
