using System.Buffers.Binary;
using System.Numerics;

namespace Neotales.Crypto
{

    /// <summary>
    /// HChaCha20, the key derivation function from RFC 7539bis used to turn a
    /// 24 byte nonce into a ChaCha20 subkey and a 16 byte nonce.
    /// </summary>
    internal static class HChaCha20
    {
        private const int KeySize = 32;
        private const int NonceSize = 16;

        /// <summary>
        /// Derives a ChaCha20 subkey and the first 16 bytes of a 24 byte nonce from a
        /// 32 byte key and a 16 byte input nonce.
        /// </summary>
        /// <param name="key">The 32 byte ChaCha20 key.</param>
        /// <param name="nonce">The 16 byte input nonce.</param>
        /// <param name="destination">
        /// Receives the 32 byte subkey followed by the 16 byte nonce for the derived
        /// ChaCha20 stream.
        /// </param>
        /// <exception cref="ArgumentException">
        /// The key, the nonce or the destination is not 32, 16 and 32 bytes respectively.
        /// </exception>
        internal static void DeriveSubkey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, Span<byte> destination)
        {
            if (key.Length != KeySize)
            {
                throw new ArgumentException("The XChaCha20 key must be 32 bytes.", nameof(key));
            }

            if (nonce.Length != NonceSize)
            {
                throw new ArgumentException("The HChaCha20 nonce must be 16 bytes.", nameof(nonce));
            }

            if (destination.Length != KeySize)
            {
                throw new ArgumentException("The XChaCha20 subkey buffer must be 32 bytes.", nameof(destination));
            }

            Span<uint> state = stackalloc uint[16];
            state[0] = 0x61707865;
            state[1] = 0x3320646e;
            state[2] = 0x79622d32;
            state[3] = 0x6b206574;
            for (var index = 0; index < 8; index++)
            {
                state[index + 4] = BinaryPrimitives.ReadUInt32LittleEndian(key.Slice(index * 4, 4));
            }

            for (var index = 0; index < 4; index++)
            {
                state[index + 12] = BinaryPrimitives.ReadUInt32LittleEndian(nonce.Slice(index * 4, 4));
            }

            for (var round = 0; round < 10; round++)
            {
                QuarterRound(ref state[0], ref state[4], ref state[8], ref state[12]);
                QuarterRound(ref state[1], ref state[5], ref state[9], ref state[13]);
                QuarterRound(ref state[2], ref state[6], ref state[10], ref state[14]);
                QuarterRound(ref state[3], ref state[7], ref state[11], ref state[15]);
                QuarterRound(ref state[0], ref state[5], ref state[10], ref state[15]);
                QuarterRound(ref state[1], ref state[6], ref state[11], ref state[12]);
                QuarterRound(ref state[2], ref state[7], ref state[8], ref state[13]);
                QuarterRound(ref state[3], ref state[4], ref state[9], ref state[14]);
            }

            WriteWord(state[0], destination, 0);
            WriteWord(state[1], destination, 4);
            WriteWord(state[2], destination, 8);
            WriteWord(state[3], destination, 12);
            WriteWord(state[12], destination, 16);
            WriteWord(state[13], destination, 20);
            WriteWord(state[14], destination, 24);
            WriteWord(state[15], destination, 28);
            state.Clear();
        }

        private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
        {
            a += b;
            d = BitOperations.RotateLeft(d ^ a, 16);
            c += d;
            b = BitOperations.RotateLeft(b ^ c, 12);
            a += b;
            d = BitOperations.RotateLeft(d ^ a, 8);
            c += d;
            b = BitOperations.RotateLeft(b ^ c, 7);
        }

        private static void WriteWord(uint word, Span<byte> destination, int offset)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(destination.Slice(offset, 4), word);
        }
    }
}
