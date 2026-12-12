using System.Text.RegularExpressions;

namespace Neotales.Crypto.Tests
{


    /// <summary>
    /// Asserts the dependency and packaging rules the crypto group claims for itself,
    /// by reading the project files rather than by trusting this file to be kept in
    /// step with them.
    /// </summary>
    /// <remarks>
    /// The rules are also enforced by the build: the
    /// <c>RejectThirdPartyCryptoDependencies</c> target refuses a
    /// <c>PackageReference</c> at pack time, and the trim and AOT analyzers run on
    /// every build. The tests are here so a change that quietly drops one of the
    /// declarations fails a test a reader can run, rather than only a gate someone
    /// has to know to run.
    /// </remarks>
    public class DependencyPolicyTests
    {
        private static readonly string[] sourceProjects =
        [
            "Crypto/src/Neotales.Crypto.csproj",
            "X509/src/Neotales.Crypto.X509.csproj",
        ];

        [Fact]
        public void Shipping_Crypto_Projects_Reject_Package_References()
        {
            var root = FindRepositoryRoot();

            foreach (var relative in sourceProjects)
            {
                var path = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
                var text = File.ReadAllText(path);
                Assert.DoesNotContain("<PackageReference", text, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("RejectThirdPartyCryptoDependencies", text, StringComparison.Ordinal);
            }
        }

        [Fact]
        public void Shipping_Crypto_Projects_Are_Marked_Trimmable_And_Aot_Compatible()
        {
            var root = FindRepositoryRoot();

            foreach (var relative in sourceProjects)
            {
                var text = File.ReadAllText(
                    Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar)));

                Assert.Contains("<IsTrimmable>true</IsTrimmable>", text, StringComparison.Ordinal);
                Assert.Contains("<IsAotCompatible>true</IsAotCompatible>", text, StringComparison.Ordinal);
            }
        }

        [Fact]
        public void Shipping_Crypto_Projects_Reference_Only_Their_Own_Group()
        {
            var root = FindRepositoryRoot();
            var groupRoot = root + Path.DirectorySeparatorChar;

            foreach (var relative in sourceProjects)
            {
                var projectPath = Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));
                var projectDirectory = Path.GetDirectoryName(projectPath)!;
                var text = File.ReadAllText(projectPath);

                foreach (Match reference in ProjectReference().Matches(text))
                {
                    // Both projects are in this repository, so every project
                    // reference in them must resolve inside its root.
                    var target = Path.GetFullPath(Path.Combine(
                        projectDirectory,
                        reference.Groups["path"].Value.Replace('/', Path.DirectorySeparatorChar)));

                    Assert.StartsWith(groupRoot, target, StringComparison.Ordinal);
                }
            }
        }

        [Fact]
        public void The_Crypto_Area_Does_Not_Embed_Unlabeled_Private_Key_Files()
        {
            var root = FindRepositoryRoot();
            var area = root;
            var secretFiles = Directory
                .EnumerateFiles(area, "*", SearchOption.AllDirectories)
                .Where(static path =>
                {
                    var sep = Path.DirectorySeparatorChar;
                    return !path.Contains($"{sep}bin{sep}", StringComparison.Ordinal)
                        && !path.Contains($"{sep}obj{sep}", StringComparison.Ordinal);
                })
                .Where(static path =>
                {
                    var name = Path.GetFileName(path);
                    return name.Contains("id_rsa", StringComparison.OrdinalIgnoreCase)
                        || name.EndsWith(".pem.key", StringComparison.OrdinalIgnoreCase)
                        || name.Contains("production", StringComparison.OrdinalIgnoreCase);
                })
                .ToArray();

            Assert.Empty(secretFiles);
        }

        [Fact]
        public void AeadAlgorithm_Does_Not_Expose_Siv_Placeholders()
        {
            var names = Enum.GetNames<AeadAlgorithm>();
            Assert.DoesNotContain("AesSiv", names);
            Assert.DoesNotContain("AesGcmSiv", names);
        }

        private static Regex ProjectReference() =>
            new(
                "<ProjectReference\\s+Include=\"(?<path>[^\"]+)\"",
                RegexOptions.None,
                TimeSpan.FromSeconds(1));

        private static string FindRepositoryRoot()
        {
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            while (directory is not null)
            {
                if (File.Exists(Path.Combine(directory.FullName, "crypto.slnx")))
                {
                    return directory.FullName;
                }

                directory = directory.Parent;
            }

            throw new InvalidOperationException("Unable to locate the repository root.");
        }
    }

}
