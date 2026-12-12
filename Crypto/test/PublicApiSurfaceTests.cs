using System.Reflection;

namespace Neotales.Crypto.Tests
{


    /// <summary>
    /// Compares the public surface of each assembly in the group, read by reflection
    /// from the built binary, with the baseline checked in beside the tests.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is a second opinion on the surface, not the first. The contract is
    /// <c>PublicAPI.Shipped.txt</c> beside each project file, which the public API
    /// analyzers hold the compiler to. This test derives the same surface
    /// independently, by reflection over the built assembly, so a change that got
    /// past the analyzer is still caught.
    /// </para>
    /// <para>
    /// The baselines live beside the tests rather than beside the projects because
    /// they are written for the reflection catalog's format, which is a flat list
    /// rather than the analyzers' declaration format. They are copied to the output
    /// directory so a test run compares against what is committed, and setting
    /// <c>UPDATE_PUBLIC_API=1</c> rewrites the committed copy for review.
    /// </para>
    /// </remarks>
    public class PublicApiSurfaceTests
    {
        [Fact]
        public void Crypto_Public_Surface_Matches_Shipped_Baseline()
        {
            AssertSurface(typeof(PemCodec).Assembly, "PublicAPI.Crypto.Shipped.txt");
        }

        [Fact]
        public void CryptoX509_Public_Surface_Matches_Shipped_Baseline()
        {
            var assembly = Assembly.Load("Neotales.Crypto.X509");
            AssertSurface(assembly, "PublicAPI.Crypto.X509.Shipped.txt");
        }

        private static void AssertSurface(Assembly assembly, string fileName)
        {
            var actual = PublicApiCatalog.Capture(assembly);
            var expectedPath = Path.Combine(AppContext.BaseDirectory, fileName);
            var sourcePath = Path.Combine(FindTestProjectDirectory(), fileName);
            var update = Environment.GetEnvironmentVariable("UPDATE_PUBLIC_API") == "1";

            if (update)
            {
                File.WriteAllText(sourcePath, actual);
            }

            Assert.True(File.Exists(expectedPath), "Missing API baseline " + fileName);
            var expected = File.ReadAllText(update ? sourcePath : expectedPath);

            Assert.Equal(Normalize(expected), Normalize(actual));
        }

        private static string Normalize(string value)
        {
            return value.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd() + "\n";
        }

        /// <summary>
        /// The directory this file was compiled from.
        /// </summary>
        /// <returns>The test project directory.</returns>
        /// <remarks>
        /// The build writes its output to <c>.artifacts/</c> at the repository root,
        /// which is not under the project, so the project directory is found by
        /// walking up to the solution and descending the project's own relative
        /// path rather than from the binary's own location.
        /// </remarks>
        private static string FindTestProjectDirectory()
        {
            const string relative = "Crypto/test";

            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null)
            {
                if (File.Exists(Path.Combine(directory.FullName, "crypto.slnx")))
                {
                    var project = Path.Combine(directory.FullName, relative.Replace('/', Path.DirectorySeparatorChar));
                    if (File.Exists(Path.Combine(project, "Neotales.Crypto.Tests.csproj")))
                    {
                        return project;
                    }

                    throw new InvalidOperationException(
                        $"The solution is at {directory.FullName} but {relative} is not under it.");
                }

                directory = directory.Parent;
            }

            throw new InvalidOperationException("Unable to locate the repository root.");
        }
    }

}
