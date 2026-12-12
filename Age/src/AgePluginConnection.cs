using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Neotales.Age
{

    /// <summary>
    /// A running plugin process and the two streams the protocol runs over: the
    /// client writes the plugin's standard input and reads its standard output, and
    /// disposes both ends when it is finished.
    /// </summary>
    internal sealed class AgePluginConnection : IDisposable
    {
        private const int Sigint = 2;

        private readonly Process process;
        private readonly StreamWriter input;
        private readonly Stream output;
        private readonly string workingDirectory;
        private readonly bool ownsWorkingDirectory;
        private int disposed;

        private AgePluginConnection(
            Process process,
            StreamWriter input,
            Stream output,
            string workingDirectory,
            bool ownsWorkingDirectory)
        {
            this.process = process;
            this.input = input;
            this.output = output;
            this.workingDirectory = workingDirectory;
            this.ownsWorkingDirectory = ownsWorkingDirectory;
        }

        /// <summary>
        /// Starts <c>age-plugin-&lt;name&gt;</c> and returns a connection to it.
        /// </summary>
        /// <param name="name">The plugin name, which selects the executable.</param>
        /// <param name="protocol">The state machine to run, as the age client passes it.</param>
        /// <param name="options">The interaction options, or the defaults.</param>
        /// <returns>The connection, which the caller disposes.</returns>
        /// <exception cref="ArgumentException">The plugin name is not a valid name.</exception>
        /// <exception cref="AgePluginProcessException">
        /// The executable does not exist, or it could not be started.
        /// </exception>
        public static AgePluginConnection Start(
            string name,
            string protocol,
            AgePluginClientOptions? options)
        {
            if (!AgePluginEncoding.IsValidName(name))
                throw new ArgumentException($"Invalid plugin name: \"{name}\".", nameof(name));

            var executable = "age-plugin-" + name;
            var workingDirectory = string.Empty;
            var ownsWorkingDirectory = false;
            Process? process = null;
            try
            {
                if (!string.IsNullOrWhiteSpace(options?.PluginDirectory))
                {
                    var pluginDirectory = Path.GetFullPath(options.PluginDirectory);
                    if (!Directory.Exists(pluginDirectory))
                        throw new DirectoryNotFoundException(pluginDirectory);

                    executable = Path.Combine(pluginDirectory, executable);
                }

                workingDirectory = CreateWorkingDirectory(options, out ownsWorkingDirectory);
                var startInfo = new ProcessStartInfo
                {
                    FileName = executable,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    WorkingDirectory = workingDirectory,
                };
                startInfo.ArgumentList.Add("--age-plugin=" + protocol);

                process = new Process
                {
                    StartInfo = startInfo,
                    EnableRaisingEvents = true,
                };
                if (!process.Start())
                    throw new InvalidOperationException("The plugin process did not start.");

                var input = process.StandardInput;
                var output = process.StandardOutput.BaseStream;
                _ = DrainStandardErrorAsync(process.StandardError.BaseStream);
                return new AgePluginConnection(
                    process,
                    input,
                    output,
                    workingDirectory,
                    ownsWorkingDirectory);
            }
            catch (Win32Exception exception) when (IsNotFoundError(exception))
            {
                CleanupStart(process, workingDirectory, ownsWorkingDirectory);
                throw new AgePluginNotFoundException(name, exception);
            }
            catch (FileNotFoundException exception)
            {
                CleanupStart(process, workingDirectory, ownsWorkingDirectory);
                throw new AgePluginNotFoundException(name, exception);
            }
            catch (DirectoryNotFoundException exception)
            {
                CleanupStart(process, workingDirectory, ownsWorkingDirectory);
                throw new AgePluginNotFoundException(name, exception);
            }
            catch (Exception exception) when (exception is not AgePluginException)
            {
                CleanupStart(process, workingDirectory, ownsWorkingDirectory);
                throw new AgePluginProcessException(
                    name,
                    "could not start the plugin process",
                    exception);
            }
        }

        /// <summary>
        /// Writes one stanza to the plugin.
        /// </summary>
        /// <param name="stanza">The stanza to write.</param>
        /// <exception cref="ObjectDisposedException">The connection is disposed.</exception>
        /// <exception cref="AgePluginWireException">The stanza is malformed.</exception>
        public void Write(Stanza stanza)
        {
            this.ThrowIfDisposed();
            AgePluginWire.Write(this.input, stanza);
        }

        /// <summary>
        /// Reads one stanza from the plugin.
        /// </summary>
        /// <returns>The stanza read.</returns>
        /// <exception cref="ObjectDisposedException">The connection is disposed.</exception>
        /// <exception cref="EndOfStreamException">The plugin ended mid stanza.</exception>
        /// <exception cref="AgePluginWireException">The stanza is malformed.</exception>
        public Stanza Read()
        {
            this.ThrowIfDisposed();
            return AgePluginWire.Read(this.output);
        }

        /// <summary>
        /// Writes a grease stanza, or nothing, as the protocol requires before the
        /// first real one.
        /// </summary>
        /// <exception cref="ObjectDisposedException">The connection is disposed.</exception>
        public void WriteGrease()
        {
            this.ThrowIfDisposed();
            AgePluginWire.WriteGrease(this.input);
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref this.disposed, 1) != 0)
                return;

            TryClose(this.input);
            TryClose(this.output);

            TryInterrupt(this.process);

            try
            {
                if (!this.process.WaitForExit(5000))
                {
                    TryKill(this.process);
                    this.process.WaitForExit(1000);
                }
            }
            catch (InvalidOperationException)
            {
            }
            catch (SystemException)
            {
            }
            finally
            {
                this.process.Dispose();
                DeleteWorkingDirectory(this.workingDirectory, this.ownsWorkingDirectory);
            }
        }

        private static void CleanupStart(
            Process? process,
            string workingDirectory,
            bool ownsWorkingDirectory)
        {
            if (process is not null)
                TryKill(process);

            process?.Dispose();
            DeleteWorkingDirectory(workingDirectory, ownsWorkingDirectory);
        }

        private static string CreateWorkingDirectory(
            AgePluginClientOptions? options,
            out bool ownsWorkingDirectory)
        {
            ownsWorkingDirectory = false;
            if (!string.IsNullOrWhiteSpace(options?.WorkingDirectory))
            {
                var requested = Path.GetFullPath(options.WorkingDirectory);
                var clientDirectory = Path.GetFullPath(Environment.CurrentDirectory);
                if (!PathsEqual(requested, clientDirectory))
                {
                    if (!Directory.Exists(requested))
                        throw new DirectoryNotFoundException(requested);

                    return requested;
                }
            }

            var directory = Directory.CreateTempSubdirectory("age-plugin-client-");
            ownsWorkingDirectory = true;
            return directory.FullName;
        }

        private static bool PathsEqual(string left, string right)
        {
            var comparison = OperatingSystem.IsWindows()
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;
            return string.Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(left)),
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(right)),
                comparison);
        }

        private static bool IsNotFoundError(Win32Exception exception)
        {
            return exception.NativeErrorCode is 2 or 3 or 32;
        }

        private static async Task DrainStandardErrorAsync(Stream stream)
        {
            var buffer = new byte[4096];
            try
            {
                while (await stream.ReadAsync(buffer.AsMemory()).ConfigureAwait(false) != 0)
                {
                }
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        // .NET has no managed API for SIGINT. Upstream Go closes the pipes and
        // signals the plugin process itself, not a process group, so the signal
        // goes to the plugin pid directly.
        [DllImport("libc", EntryPoint = "kill", SetLastError = true)]
        private static extern int Kill(int processId, int signal);

        private static void TryInterrupt(Process process)
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                // There is no supported way to send CTRL_C_EVENT to a detached
                // console child, so Windows keeps the hard-kill fallback.
                TryKill(process);
                return;
            }

            try
            {
                if (!process.HasExited)
                    _ = Kill(process.Id, Sigint);
            }
            catch (Exception)
            {
            }
        }

        private static void TryKill(Process process)
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }
            catch (NotSupportedException)
            {
            }
            catch (SystemException)
            {
            }
        }

        private static void TryClose(TextWriter writer)
        {
            try
            {
                writer.Close();
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private static void TryClose(Stream stream)
        {
            try
            {
                stream.Close();
            }
            catch (IOException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private static void DeleteWorkingDirectory(string path, bool owned)
        {
            if (!owned)
                return;

            try
            {
                Directory.Delete(path, recursive: true);
            }
            catch (DirectoryNotFoundException)
            {
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private void ThrowIfDisposed()
        {
            ObjectDisposedException.ThrowIf(this.disposed != 0, this);
        }
    }
}
