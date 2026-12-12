using System.Runtime.CompilerServices;

/*
 * The zeroization suite in this package asserts that the buffers holding key
 * material, seeds and plaintext are cleared. Doing that by inspection is not
 * possible, so every sensitive buffer in the assembly is offered to an observer
 * as it is created, and the observer reports the buffers that are still non-zero
 * when the operation under test returns. The hook behind it is internal, so a
 * consumer does not get a way to enumerate the library's secret buffers and a
 * test does.
 */

[assembly: InternalsVisibleTo("Neotales.KeePass.Tests")]
