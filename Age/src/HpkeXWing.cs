using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

using Neotales.Crypto;

namespace Neotales.Age
{

    /// <summary>
    /// The two post-quantum recipient constructions this package supports: the
    /// X-Wing hybrid of ML-KEM-768 and X25519, and the tagged hybrid of ML-KEM-768 and
    /// NIST P-256.
    /// </summary>
    /// <remarks>
    /// Neither is part of the age v1 specification. Both are age roadmap extensions,
    /// and the stanza types they write are the ones the roadmap names,
    /// <c>mlkem768x25519</c>, <c>p256tag</c> and <c>mlkem768p256tag</c>. The X-Wing
    /// combiner is the one draft X-Wing specifies: SHA3-256 over the ML-KEM shared
    /// secret, the X25519 shared secret, the X25519 ciphertext, the X25519 public key
    /// and the label, which is the domain separator binding the two halves to each
    /// other rather than concatenating them.
    /// </remarks>
    internal static class HpkeXWing
    {
        /// <summary>The length of the X-Wing seed, which is also the X25519 private key.</summary>
        internal const int SeedLength = 32;

        /// <summary>The length of the ML-KEM-768 private seed the X-Wing seed expands to.</summary>
        internal const int MlKemPrivateSeedLength = 64;

        /// <summary>The length of an ML-KEM-768 encapsulation key.</summary>
        internal const int MlKemPublicKeyLength = 1184;

        /// <summary>The length of an ML-KEM-768 ciphertext.</summary>
        internal const int MlKemCiphertextLength = 1088;

        /// <summary>The length of an X25519 public key or private key.</summary>
        internal const int X25519KeyLength = 32;

        /// <summary>The length of a hybrid public key: the ML-KEM key then the X25519 key.</summary>
        internal const int PublicKeyLength = MlKemPublicKeyLength + X25519KeyLength;

        /// <summary>The length of a hybrid encapsulated key: the ML-KEM ciphertext then the X25519 share.</summary>
        internal const int EncapsulatedKeyLength = MlKemCiphertextLength + X25519KeyLength;

        /// <summary>The length of the combined shared secret the HPKE context is built from.</summary>
        internal const int SharedSecretLength = 32;

        /// <summary>The file key length the age specification fixes.</summary>
        internal const int FileKeyLength = 16;

        /// <summary>The length of a wrapped file key: the 16-byte key and its 16-byte tag.</summary>
        internal const int WrappedFileKeyLength = 32;

        /// <summary>The stanza type the X-Wing hybrid writes.</summary>
        internal const string StanzaType = "mlkem768x25519";

        /// <summary>The length of a compressed P-256 point.</summary>
        internal const int P256CompressedPublicKeyLength = 33;

        /// <summary>The length of an uncompressed P-256 point.</summary>
        internal const int P256UncompressedPublicKeyLength = 65;

        /// <summary>The length of a P-256 ECDH encapsulated key, which is its own public point.</summary>
        internal const int P256EncapsulatedKeyLength = 65;

        /// <summary>The length of a tagged hybrid public key: the ML-KEM key then a P-256 point.</summary>
        internal const int MlKemP256PublicKeyLength =
            MlKemPublicKeyLength + P256UncompressedPublicKeyLength;

        /// <summary>
        /// The length of a tagged hybrid encapsulated key: the ML-KEM ciphertext then a
        /// P-256 point.
        /// </summary>
        internal const int MlKemP256EncapsulatedKeyLength =
            MlKemCiphertextLength + P256UncompressedPublicKeyLength;

        /// <summary>The length of the recipient tag that distinguishes a public key.</summary>
        internal const int TagLength = 4;

        /// <summary>The stanza type the P-256 tagged recipient writes.</summary>
        internal const string P256TagStanzaType = "p256tag";

        /// <summary>The stanza type the ML-KEM-768 and P-256 tagged recipient writes.</summary>
        internal const string MlKemP256TagStanzaType = "mlkem768p256tag";

        private const int HpkeKeyLength = 32;
        private const int HpkeNonceLength = 12;
        private const int HashLength = 32;

        private static readonly byte[] empty = [];
        private static readonly byte[] hpkePrefix = "HPKE-v1"u8.ToArray();
        private static readonly byte[] emptyHashKey = new byte[HashLength];

        private static readonly byte[] suiteId =
        [
            0x48, 0x50, 0x4b, 0x45, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03,
        ];

        private static readonly byte[] info =
            "age-encryption.org/mlkem768x25519"u8.ToArray();

        private static readonly byte[] xWingLabel =
            [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

        private static readonly byte[] p256KemSuiteId =
            [0x4b, 0x45, 0x4d, 0x00, 0x10];

        private static readonly byte[] p256SuiteId =
            [0x48, 0x50, 0x4b, 0x45, 0x00, 0x10, 0x00, 0x01, 0x00, 0x03];

        private static readonly byte[] p256TagInfo =
            "age-encryption.org/p256tag"u8.ToArray();

        private static readonly byte[] mlKemP256SuiteId =
            [0x48, 0x50, 0x4b, 0x45, 0x00, 0x50, 0x00, 0x01, 0x00, 0x03];

        private static readonly byte[] mlKemP256TagInfo =
            "age-encryption.org/mlkem768p256tag"u8.ToArray();

        private static readonly byte[] mlKemP256Label =
            "MLKEM768-P256"u8.ToArray();

        private static readonly BigInteger p256Prime = new(
            Convert.FromHexString(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
            isUnsigned: true,
            isBigEndian: true);

        private static readonly BigInteger p256CurveB = new(
            Convert.FromHexString(
                "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
            isUnsigned: true,
            isBigEndian: true);

        private static readonly BigInteger p256SqrtExponent = (p256Prime + 1) / 4;

        /// <summary>
        /// Refuses to run on a platform without ML-KEM-768, SHAKE-256 and SHA3-256, so a
        /// caller gets one clear exception rather than a failure deeper in the derivation.
        /// </summary>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static void EnsureSupported()
        {
            if (!MLKem.IsSupported)
            {
                throw new PlatformNotSupportedException(
                    "age ML-KEM-768 X25519 requires ML-KEM support on this platform.");
            }

            if (!Shake256.IsSupported)
            {
                throw new PlatformNotSupportedException(
                    "age ML-KEM-768 X25519 requires SHAKE-256 support on this platform.");
            }

            if (!SHA3_256.IsSupported)
            {
                throw new PlatformNotSupportedException(
                    "age ML-KEM-768 X25519 requires SHA3-256 support on this platform.");
            }
        }

        /// <summary>
        /// Expands an X-Wing seed into the ML-KEM-768 and X25519 key pair, and builds the
        /// hybrid public key.
        /// </summary>
        /// <param name="seed">The 32-byte X-Wing seed.</param>
        /// <param name="x25519PrivateKey">
        /// The X25519 private key, which is the seed itself, so the caller can hold it
        /// for the HPKE key schedule.
        /// </param>
        /// <returns>The 1,216-byte hybrid public key.</returns>
        /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static byte[] CreatePublicKey(
            ReadOnlySpan<byte> seed,
            out byte[] x25519PrivateKey)
        {
            EnsureSupported();
            ValidateSeed(seed);

            var mlKemPrivateSeed = ExpandPrivateSeed(seed, out x25519PrivateKey);
            byte[]? x25519PublicKey = null;
            byte[]? publicKey = null;
            try
            {
                using var mlKem = MLKem.ImportPrivateSeed(
                    MLKemAlgorithm.MLKem768,
                    mlKemPrivateSeed);
                x25519PublicKey = new byte[X25519KeyLength];
                KeyAgreement.DerivePublicKey(
                    KeyAgreementAlgorithm.X25519,
                    x25519PrivateKey,
                    x25519PublicKey);

                publicKey = new byte[PublicKeyLength];
                mlKem.ExportEncapsulationKey(publicKey.AsSpan(0, MlKemPublicKeyLength));
                x25519PublicKey.CopyTo(publicKey.AsSpan(MlKemPublicKeyLength));
                return publicKey;
            }
            catch
            {
                if (publicKey is not null)
                {
                    CryptographicOperations.ZeroMemory(publicKey);
                }

                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mlKemPrivateSeed);
                if (x25519PublicKey is not null)
                {
                    CryptographicOperations.ZeroMemory(x25519PublicKey);
                }
            }
        }

        /// <summary>
        /// Refuses a hybrid public key the platform cannot import, so a malformed key is
        /// caught before it reaches a key encapsulation.
        /// </summary>
        /// <param name="publicKey">The hybrid public key.</param>
        /// <exception cref="FormatException">The key is the wrong length or is not importable.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static void ValidatePublicKey(ReadOnlySpan<byte> publicKey)
        {
            EnsureSupported();
            if (publicKey.Length != PublicKeyLength)
            {
                throw new FormatException("The age ML-KEM-768 X25519 public key is invalid.");
            }

            try
            {
                using var mlKem = MLKem.ImportEncapsulationKey(
                    MLKemAlgorithm.MLKem768,
                    publicKey[..MlKemPublicKeyLength]);
            }
            catch (Exception exception) when (
                exception is ArgumentException or CryptographicException)
            {
                throw new FormatException(
                    "The age ML-KEM-768 X25519 public key is invalid.",
                    exception);
            }
        }

        /// <summary>
        /// Expands an X-Wing seed into an ML-KEM-768 key, discarding the X25519 half the
        /// expansion also produces.
        /// </summary>
        /// <param name="seed">The 32-byte X-Wing seed.</param>
        /// <returns>The ML-KEM-768 key, which the caller disposes.</returns>
        /// <exception cref="ArgumentException">The seed is not 32 bytes.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static MLKem CreateMlKemKey(ReadOnlySpan<byte> seed)
        {
            EnsureSupported();
            ValidateSeed(seed);

            var mlKemPrivateSeed = ExpandPrivateSeed(seed, out var x25519PrivateKey);
            try
            {
                return MLKem.ImportPrivateSeed(
                    MLKemAlgorithm.MLKem768,
                    mlKemPrivateSeed);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(mlKemPrivateSeed);
                CryptographicOperations.ZeroMemory(x25519PrivateKey);
            }
        }

        /// <summary>
        /// Wraps a file key to an X-Wing hybrid recipient, producing the
        /// <c>mlkem768x25519</c> stanza.
        /// </summary>
        /// <param name="publicKey">The 1,216-byte hybrid public key.</param>
        /// <param name="fileKey">The 16-byte file key.</param>
        /// <returns>The recipient stanza.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="fileKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static Stanza WrapFileKey(ReadOnlySpan<byte> publicKey, byte[] fileKey)
        {
            ArgumentNullException.ThrowIfNull(fileKey);
            EnsureSupported();
            ValidatePublicKey(publicKey);
            if (fileKey.Length != FileKeyLength)
            {
                throw new ArgumentException("The age file key must contain 16 bytes.", nameof(fileKey));
            }

            var ephemeralSecret = RandomNumberGenerator.GetBytes(X25519KeyLength);
            byte[]? ephemeralShare = null;
            byte[]? x25519SharedSecret = null;
            byte[]? mlKemSharedSecret = null;
            byte[]? mlKemCiphertext = null;
            byte[]? encapsulatedKey = null;
            byte[]? sharedSecret = null;
            HpkeContext? context = null;
            byte[]? body = null;
            try
            {
                ephemeralShare = new byte[X25519KeyLength];
                KeyAgreement.DerivePublicKey(
                    KeyAgreementAlgorithm.X25519,
                    ephemeralSecret,
                    ephemeralShare);
                x25519SharedSecret = new byte[X25519KeyLength];
                if (!KeyAgreement.TryDeriveSharedSecret(
                    KeyAgreementAlgorithm.X25519,
                    ephemeralSecret,
                    publicKey[MlKemPublicKeyLength..],
                    x25519SharedSecret))
                {
                    throw new CryptographicException(
                        "The X25519 public key produced an all-zero shared secret.");
                }

                using var mlKem = MLKem.ImportEncapsulationKey(
                    MLKemAlgorithm.MLKem768,
                    publicKey[..MlKemPublicKeyLength]);
                mlKemCiphertext = new byte[MlKemCiphertextLength];
                mlKemSharedSecret = new byte[SharedSecretLength];
                mlKem.Encapsulate(mlKemCiphertext, mlKemSharedSecret);

                encapsulatedKey = new byte[EncapsulatedKeyLength];
                mlKemCiphertext.CopyTo(encapsulatedKey, 0);
                ephemeralShare.CopyTo(encapsulatedKey.AsSpan(MlKemCiphertextLength));
                sharedSecret = CombineSharedSecrets(
                    mlKemSharedSecret,
                    x25519SharedSecret,
                    encapsulatedKey.AsSpan(MlKemCiphertextLength),
                    publicKey[MlKemPublicKeyLength..]);
                context = CreateHpkeContext(sharedSecret);
                body = AeadCipher.Encrypt(
                    AeadAlgorithm.ChaCha20Poly1305,
                    context.Key,
                    context.Nonce,
                    fileKey,
                    empty);

                var result = new Stanza(
                    StanzaType,
                    [AgeBase64.Encode(encapsulatedKey)],
                    body);
                body = null;
                encapsulatedKey = null;
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(ephemeralSecret);
                ZeroIfPresent(ref ephemeralShare);
                ZeroIfPresent(ref x25519SharedSecret);
                ZeroIfPresent(ref mlKemSharedSecret);
                ZeroIfPresent(ref mlKemCiphertext);
                ZeroIfPresent(ref encapsulatedKey);
                ZeroIfPresent(ref sharedSecret);
                ZeroIfPresent(ref body);
                context?.Dispose();
            }
        }

        /// <summary>
        /// Refuses a compressed P-256 point that is not on the curve.
        /// </summary>
        /// <param name="publicKey">The 33-byte compressed point.</param>
        /// <exception cref="FormatException">The point is the wrong length or is not on the curve.</exception>
        internal static void ValidateP256PublicKey(ReadOnlySpan<byte> publicKey)
        {
            _ = ExpandP256PublicKey(publicKey);
        }

        /// <summary>
        /// Refuses a tagged hybrid public key whose ML-KEM half cannot be imported or
        /// whose P-256 half is not on the curve.
        /// </summary>
        /// <param name="publicKey">The 1,249-byte public key.</param>
        /// <exception cref="FormatException">The key is the wrong length or is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static void ValidateMlKemP256PublicKey(ReadOnlySpan<byte> publicKey)
        {
            EnsureSupported();
            if (publicKey.Length != MlKemP256PublicKeyLength)
            {
                throw new FormatException("The age ML-KEM-768 P-256 tag public key is invalid.");
            }

            ValidateP256Point(publicKey[MlKemPublicKeyLength..]);
            try
            {
                using var mlKem = MLKem.ImportEncapsulationKey(
                    MLKemAlgorithm.MLKem768,
                    publicKey[..MlKemPublicKeyLength]);
            }
            catch (Exception exception) when (
                exception is ArgumentException or CryptographicException)
            {
                throw new FormatException(
                    "The age ML-KEM-768 P-256 tag public key is invalid.",
                    exception);
            }
        }

        /// <summary>
        /// Wraps a file key to a P-256 tagged recipient, producing the <c>p256tag</c>
        /// stanza: the recipient tag, the P-256 encapsulated key, and the HPKE sealed
        /// file key.
        /// </summary>
        /// <param name="publicKey">The 33-byte compressed P-256 point.</param>
        /// <param name="fileKey">The 16-byte file key.</param>
        /// <returns>The recipient stanza.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="fileKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        internal static Stanza WrapP256TagFileKey(
            ReadOnlySpan<byte> publicKey,
            byte[] fileKey)
        {
            ArgumentNullException.ThrowIfNull(fileKey);
            ValidateFileKey(fileKey);
            var recipientPoint = ExpandP256PublicKey(publicKey);
            byte[]? encapsulatedKey = null;
            byte[]? dhSecret = null;
            byte[]? sharedSecret = null;
            HpkeContext? context = null;
            byte[]? body = null;
            byte[]? tag = null;
            try
            {
                using var ephemeral = CreateP256EphemeralKey();
                encapsulatedKey = ExportP256Point(ephemeral.ExportParameters(false).Q);
                using var recipient = CreateP256PublicKey(recipientPoint);
                dhSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
                ValidateP256SharedSecret(dhSecret);
                sharedSecret = ExtractP256SharedSecret(
                    dhSecret,
                    encapsulatedKey,
                    recipientPoint);
                context = CreateHpkeContext(
                    sharedSecret,
                    p256SuiteId,
                    p256TagInfo);
                body = AeadCipher.Encrypt(
                    AeadAlgorithm.ChaCha20Poly1305,
                    context.Key,
                    context.Nonce,
                    fileKey,
                    empty);
                tag = ComputeTag(
                    encapsulatedKey,
                    publicKey,
                    p256TagInfo,
                    P256EncapsulatedKeyLength);
                var result = new Stanza(
                    P256TagStanzaType,
                    [AgeBase64.Encode(tag), AgeBase64.Encode(encapsulatedKey)],
                    body);
                tag = null;
                body = null;
                encapsulatedKey = null;
                return result;
            }
            finally
            {
                ZeroIfPresent(ref encapsulatedKey);
                ZeroIfPresent(ref dhSecret);
                ZeroIfPresent(ref sharedSecret);
                ZeroIfPresent(ref body);
                ZeroIfPresent(ref tag);
                context?.Dispose();
                CryptographicOperations.ZeroMemory(recipientPoint);
            }
        }

        /// <summary>
        /// Wraps a file key to a tagged hybrid recipient, producing the
        /// <c>mlkem768p256tag</c> stanza.
        /// </summary>
        /// <param name="publicKey">The 1,249-byte public key.</param>
        /// <param name="fileKey">The 16-byte file key.</param>
        /// <returns>The recipient stanza.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="fileKey"/> is null.</exception>
        /// <exception cref="FormatException">The public key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static Stanza WrapMlKem768P256TagFileKey(
            ReadOnlySpan<byte> publicKey,
            byte[] fileKey)
        {
            ArgumentNullException.ThrowIfNull(fileKey);
            ValidateMlKemP256PublicKey(publicKey);
            ValidateFileKey(fileKey);
            var recipientPoint = publicKey[MlKemPublicKeyLength..].ToArray();
            byte[]? encapsulatedKey = null;
            byte[]? p256SharedSecret = null;
            byte[]? mlKemSharedSecret = null;
            byte[]? sharedSecret = null;
            HpkeContext? context = null;
            byte[]? body = null;
            byte[]? tag = null;
            try
            {
                encapsulatedKey = new byte[MlKemP256EncapsulatedKeyLength];
                mlKemSharedSecret = new byte[SharedSecretLength];
                using (var mlKem = MLKem.ImportEncapsulationKey(
                    MLKemAlgorithm.MLKem768,
                    publicKey[..MlKemPublicKeyLength]))
                {
                    mlKem.Encapsulate(
                        encapsulatedKey.AsSpan(0, MlKemCiphertextLength),
                        mlKemSharedSecret);
                }

                using var ephemeral = CreateP256EphemeralKey();
                var ephemeralShare = ExportP256Point(ephemeral.ExportParameters(false).Q);
                try
                {
                    ephemeralShare.CopyTo(
                        encapsulatedKey.AsSpan(MlKemCiphertextLength));
                    using var recipient = CreateP256PublicKey(recipientPoint);
                    p256SharedSecret = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
                    ValidateP256SharedSecret(p256SharedSecret);
                    sharedSecret = CombineMlKemP256SharedSecrets(
                        mlKemSharedSecret,
                        p256SharedSecret,
                        encapsulatedKey.AsSpan(MlKemCiphertextLength),
                        recipientPoint);
                    context = CreateHpkeContext(
                        sharedSecret,
                        mlKemP256SuiteId,
                        mlKemP256TagInfo);
                    body = AeadCipher.Encrypt(
                        AeadAlgorithm.ChaCha20Poly1305,
                        context.Key,
                        context.Nonce,
                        fileKey,
                        empty);
                    tag = ComputeTag(
                        encapsulatedKey,
                        recipientPoint,
                        mlKemP256TagInfo,
                        MlKemP256EncapsulatedKeyLength);
                    var result = new Stanza(
                        MlKemP256TagStanzaType,
                        [AgeBase64.Encode(tag), AgeBase64.Encode(encapsulatedKey)],
                        body);
                    tag = null;
                    body = null;
                    encapsulatedKey = null;
                    return result;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(ephemeralShare);
                }
            }
            finally
            {
                ZeroIfPresent(ref encapsulatedKey);
                ZeroIfPresent(ref p256SharedSecret);
                ZeroIfPresent(ref mlKemSharedSecret);
                ZeroIfPresent(ref sharedSecret);
                ZeroIfPresent(ref body);
                ZeroIfPresent(ref tag);
                context?.Dispose();
                CryptographicOperations.ZeroMemory(recipientPoint);
            }
        }

        /// <summary>
        /// Computes the recipient tag of a P-256 tagged recipient, which lets a caller
        /// match a header against a public key without a key exchange.
        /// </summary>
        /// <param name="encapsulatedKey">The 65-byte P-256 encapsulated key from the stanza.</param>
        /// <param name="publicKey">The 33-byte compressed P-256 point.</param>
        /// <returns>The 4-byte tag.</returns>
        /// <exception cref="FormatException">The recipient key is invalid.</exception>
        internal static byte[] ComputeP256Tag(
            ReadOnlySpan<byte> encapsulatedKey,
            ReadOnlySpan<byte> publicKey)
        {
            ValidateP256PublicKey(publicKey);
            return ComputeTag(
                encapsulatedKey,
                publicKey,
                p256TagInfo,
                P256EncapsulatedKeyLength);
        }

        /// <summary>
        /// Computes the recipient tag of a tagged hybrid recipient, binding the ML-KEM
        /// and P-256 halves together as well as binding the recipient.
        /// </summary>
        /// <param name="encapsulatedKey">
        /// The 1,153-byte encapsulated key from the stanza.
        /// </param>
        /// <param name="publicKey">The 1,249-byte public key.</param>
        /// <returns>The 4-byte tag.</returns>
        /// <exception cref="FormatException">The recipient key is invalid.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static byte[] ComputeMlKem768P256Tag(
            ReadOnlySpan<byte> encapsulatedKey,
            ReadOnlySpan<byte> publicKey)
        {
            ValidateMlKemP256PublicKey(publicKey);
            return ComputeTag(
                encapsulatedKey,
                publicKey[MlKemPublicKeyLength..],
                mlKemP256TagInfo,
                MlKemP256EncapsulatedKeyLength);
        }

        /// <summary>
        /// Recovers a file key from an <c>mlkem768x25519</c> stanza.
        /// </summary>
        /// <param name="seed">The 32-byte X-Wing seed.</param>
        /// <param name="x25519PrivateKey">The X25519 private key.</param>
        /// <param name="publicKey">The hybrid public key, for the combiner.</param>
        /// <param name="encapsulatedKey">The 1,120-byte encapsulated key from the stanza.</param>
        /// <param name="body">The 32-byte sealed file key from the stanza.</param>
        /// <returns>
        /// The 16-byte file key, or <see langword="null"/> when the stanza does not
        /// belong to this identity.
        /// </returns>
        /// <exception cref="AgeException">The stanza is the wrong size, or the seal does not open.</exception>
        /// <exception cref="PlatformNotSupportedException">A required algorithm is missing.</exception>
        internal static byte[]? OpenFileKey(
            ReadOnlySpan<byte> seed,
            ReadOnlySpan<byte> x25519PrivateKey,
            ReadOnlySpan<byte> publicKey,
            ReadOnlySpan<byte> encapsulatedKey,
            ReadOnlySpan<byte> body)
        {
            EnsureSupported();
            if (encapsulatedKey.Length != EncapsulatedKeyLength)
            {
                throw new AgeException(
                    "The mlkem768x25519 recipient has an invalid encapsulated key.");
            }

            if (body.Length != WrappedFileKeyLength)
            {
                throw new AgeException(
                    "The mlkem768x25519 recipient has an invalid ciphertext size.");
            }

            byte[]? mlKemSharedSecret = null;
            byte[]? x25519SharedSecret = null;
            byte[]? sharedSecret = null;
            HpkeContext? context = null;
            byte[]? opened = null;
            try
            {
                using var mlKem = CreateMlKemKey(seed);
                mlKemSharedSecret = new byte[SharedSecretLength];
                mlKem.Decapsulate(encapsulatedKey[..MlKemCiphertextLength], mlKemSharedSecret);

                x25519SharedSecret = new byte[X25519KeyLength];
                if (!KeyAgreement.TryDeriveSharedSecret(
                    KeyAgreementAlgorithm.X25519,
                    x25519PrivateKey,
                    encapsulatedKey[MlKemCiphertextLength..],
                    x25519SharedSecret))
                {
                    throw new AgeException(
                        "The mlkem768x25519 recipient contains an invalid X25519 share.");
                }

                sharedSecret = CombineSharedSecrets(
                    mlKemSharedSecret,
                    x25519SharedSecret,
                    encapsulatedKey[MlKemCiphertextLength..],
                    publicKey[MlKemPublicKeyLength..]);
                context = CreateHpkeContext(sharedSecret);
                if (!AeadCipher.TryDecrypt(
                    AeadAlgorithm.ChaCha20Poly1305,
                    context.Key,
                    context.Nonce,
                    body,
                    empty,
                    out opened))
                {
                    opened = null;
                    return null;
                }

                if (opened.Length != FileKeyLength)
                {
                    throw new AgeException("The mlkem768x25519 recipient has an invalid file key.");
                }

                var result = opened;
                opened = null;
                return result;
            }
            catch (AgeException)
            {
                throw;
            }
            catch (PlatformNotSupportedException)
            {
                throw;
            }
            catch (CryptographicException exception)
            {
                throw new AgeException("The mlkem768x25519 recipient is invalid.", exception);
            }
            finally
            {
                ZeroIfPresent(ref mlKemSharedSecret);
                ZeroIfPresent(ref x25519SharedSecret);
                ZeroIfPresent(ref sharedSecret);
                ZeroIfPresent(ref opened);
                context?.Dispose();
            }
        }

        private static void ValidateFileKey(byte[] fileKey)
        {
            if (fileKey.Length != FileKeyLength)
            {
                throw new ArgumentException("The age file key must contain 16 bytes.", nameof(fileKey));
            }
        }

        private static byte[] ExpandP256PublicKey(ReadOnlySpan<byte> publicKey)
        {
            if (publicKey.Length != P256CompressedPublicKeyLength ||
                (publicKey[0] != 0x02 && publicKey[0] != 0x03))
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            var x = new BigInteger(
                publicKey[1..],
                isUnsigned: true,
                isBigEndian: true);
            if (x >= p256Prime)
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            var xSquared = BigInteger.Remainder(x * x, p256Prime);
            var ySquared = BigInteger.Remainder(
                (xSquared * x) + ((p256Prime - 3) * x) + p256CurveB,
                p256Prime);
            var y = BigInteger.ModPow(ySquared, p256SqrtExponent, p256Prime);
            if (BigInteger.Remainder(y * y, p256Prime) != ySquared)
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            var odd = publicKey[0] == 0x03;
            if (y.IsEven == odd)
            {
                y = p256Prime - y;
            }

            var expanded = new byte[P256UncompressedPublicKeyLength];
            expanded[0] = 0x04;
            publicKey[1..].CopyTo(expanded.AsSpan(1, 32));
            var yBytes = y.ToByteArray(isUnsigned: true, isBigEndian: true);
            if (yBytes.Length > 32)
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            var paddedY = new byte[32];
            yBytes.CopyTo(paddedY.AsSpan(32 - yBytes.Length));
            paddedY.CopyTo(expanded.AsSpan(33, 32));
            ValidateP256Point(expanded);
            return expanded;
        }

        private static void ValidateP256Point(ReadOnlySpan<byte> point)
        {
            if (point.Length != P256UncompressedPublicKeyLength || point[0] != 0x04)
            {
                throw new FormatException("The age P-256 tag public key is invalid.");
            }

            var parameters = CreateP256Parameters(point);
            try
            {
                parameters.Validate();
                using var key = ECDiffieHellman.Create(parameters);
            }
            catch (Exception exception) when (
                exception is ArgumentException or CryptographicException)
            {
                throw new FormatException(
                    "The age P-256 tag public key is invalid.",
                    exception);
            }
        }

        private static ECParameters CreateP256Parameters(ReadOnlySpan<byte> point)
        {
            return new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = point[1..33].ToArray(),
                    Y = point[33..65].ToArray(),
                },
            };
        }

        private static ECDiffieHellman CreateP256EphemeralKey()
        {
            return ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        }

        private static ECDiffieHellman CreateP256PublicKey(ReadOnlySpan<byte> point)
        {
            return ECDiffieHellman.Create(CreateP256Parameters(point));
        }

        private static byte[] ExportP256Point(ECPoint point)
        {
            var x = point.X
                ?? throw new CryptographicException("The P-256 public key has no X coordinate.");
            var y = point.Y
                ?? throw new CryptographicException("The P-256 public key has no Y coordinate.");
            if (x.Length != 32 || y.Length != 32)
            {
                throw new CryptographicException("The P-256 public key has an invalid size.");
            }

            var result = new byte[P256UncompressedPublicKeyLength];
            result[0] = 0x04;
            x.CopyTo(result.AsSpan(1));
            y.CopyTo(result.AsSpan(33));
            return result;
        }

        private static void ValidateP256SharedSecret(ReadOnlySpan<byte> sharedSecret)
        {
            if (sharedSecret.Length != SharedSecretLength)
            {
                throw new CryptographicException("The P-256 key agreement produced an invalid secret.");
            }

            for (var i = 0; i < sharedSecret.Length; i++)
            {
                if (sharedSecret[i] != 0)
                {
                    return;
                }
            }

            throw new CryptographicException("The P-256 key agreement produced an invalid secret.");
        }

        private static byte[] ExtractP256SharedSecret(
            ReadOnlySpan<byte> dhSecret,
            ReadOnlySpan<byte> ephemeralShare,
            ReadOnlySpan<byte> recipientShare)
        {
            var kemContext = new byte[ephemeralShare.Length + recipientShare.Length];
            byte[]? prk = null;
            byte[]? labeledInfo = null;
            try
            {
                ephemeralShare.CopyTo(kemContext);
                recipientShare.CopyTo(kemContext.AsSpan(ephemeralShare.Length));
                prk = LabeledExtract("eae_prk", dhSecret, p256KemSuiteId);
                labeledInfo = CreateLabeledInfo(
                    "shared_secret",
                    kemContext,
                    SharedSecretLength,
                    p256KemSuiteId);
                return HKDF.Expand(
                    HashAlgorithmName.SHA256,
                    prk,
                    SharedSecretLength,
                    labeledInfo);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(kemContext);
                ZeroIfPresent(ref prk);
                ZeroIfPresent(ref labeledInfo);
            }
        }

        private static byte[] CombineMlKemP256SharedSecrets(
            ReadOnlySpan<byte> mlKemSharedSecret,
            ReadOnlySpan<byte> p256SharedSecret,
            ReadOnlySpan<byte> p256Ciphertext,
            ReadOnlySpan<byte> p256PublicKey)
        {
            var input = new byte[
                SharedSecretLength
                + SharedSecretLength
                + P256UncompressedPublicKeyLength
                + P256UncompressedPublicKeyLength
                + mlKemP256Label.Length];
            try
            {
                mlKemSharedSecret.CopyTo(input);
                p256SharedSecret.CopyTo(input.AsSpan(SharedSecretLength));
                p256Ciphertext.CopyTo(
                    input.AsSpan(SharedSecretLength + SharedSecretLength));
                p256PublicKey.CopyTo(
                    input.AsSpan(
                        SharedSecretLength + SharedSecretLength +
                        P256UncompressedPublicKeyLength));
                mlKemP256Label.CopyTo(
                    input.AsSpan(
                        SharedSecretLength + SharedSecretLength +
                        (2 * P256UncompressedPublicKeyLength)));
                return SHA3_256.HashData(input);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(input);
            }
        }

        private static byte[] ComputeTag(
            ReadOnlySpan<byte> encapsulatedKey,
            ReadOnlySpan<byte> recipientKey,
            ReadOnlySpan<byte> label,
            int expectedEncapsulatedKeyLength)
        {
            if (encapsulatedKey.Length != expectedEncapsulatedKeyLength)
            {
                throw new ArgumentException(
                    "The encapsulated key has an invalid length.",
                    nameof(encapsulatedKey));
            }

            var recipientHash = SHA256.HashData(recipientKey);
            var input = new byte[encapsulatedKey.Length + TagLength];
            byte[]? result = null;
            try
            {
                encapsulatedKey.CopyTo(input);
                recipientHash.AsSpan(0, TagLength).CopyTo(input.AsSpan(encapsulatedKey.Length));
                result = HMACSHA256.HashData(label.ToArray(), input);
                return result[..TagLength];
            }
            finally
            {
                CryptographicOperations.ZeroMemory(recipientHash);
                CryptographicOperations.ZeroMemory(input);
                ZeroIfPresent(ref result);
            }
        }

        private static byte[] ExpandPrivateSeed(
            ReadOnlySpan<byte> seed,
            out byte[] x25519PrivateKey)
        {
            var expanded = new byte[MlKemPrivateSeedLength + X25519KeyLength];
            byte[]? mlKemPrivateSeed = null;
            x25519PrivateKey = [];
            try
            {
                Shake256.HashData(seed, expanded);
                mlKemPrivateSeed = [.. expanded[..MlKemPrivateSeedLength]];
                x25519PrivateKey = [.. expanded[MlKemPrivateSeedLength..]];
                var result = mlKemPrivateSeed;
                mlKemPrivateSeed = null;
                return result;
            }
            catch
            {
                if (mlKemPrivateSeed is not null)
                {
                    CryptographicOperations.ZeroMemory(mlKemPrivateSeed);
                }

                CryptographicOperations.ZeroMemory(x25519PrivateKey);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expanded);
            }
        }

        private static void ValidateSeed(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != SeedLength)
            {
                throw new ArgumentException("The X-Wing seed must contain 32 bytes.", nameof(seed));
            }
        }

        private static byte[] CombineSharedSecrets(
            ReadOnlySpan<byte> mlKemSharedSecret,
            ReadOnlySpan<byte> x25519SharedSecret,
            ReadOnlySpan<byte> x25519Ciphertext,
            ReadOnlySpan<byte> x25519PublicKey)
        {
            var input = new byte[
                SharedSecretLength
                + X25519KeyLength
                + X25519KeyLength
                + X25519KeyLength
                + xWingLabel.Length];
            try
            {
                mlKemSharedSecret.CopyTo(input);
                x25519SharedSecret.CopyTo(input.AsSpan(SharedSecretLength));
                x25519Ciphertext.CopyTo(input.AsSpan(SharedSecretLength + X25519KeyLength));
                x25519PublicKey.CopyTo(
                    input.AsSpan(SharedSecretLength + (2 * X25519KeyLength)));
                xWingLabel.CopyTo(
                    input.AsSpan(SharedSecretLength + (3 * X25519KeyLength)));
                return SHA3_256.HashData(input);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(input);
            }
        }

        private static HpkeContext CreateHpkeContext(byte[] sharedSecret)
        {
            return CreateHpkeContext(sharedSecret, suiteId, info);
        }

        private static HpkeContext CreateHpkeContext(
            byte[] sharedSecret,
            ReadOnlySpan<byte> suiteId,
            ReadOnlySpan<byte> info)
        {
            var pskIdHash = LabeledExtract("psk_id_hash", empty, suiteId);
            var infoHash = LabeledExtract("info_hash", info, suiteId);
            var keyScheduleContext = new byte[1 + HashLength + HashLength];
            byte[]? key = null;
            byte[]? nonce = null;
            try
            {
                keyScheduleContext[0] = 0;
                pskIdHash.CopyTo(keyScheduleContext, 1);
                infoHash.CopyTo(keyScheduleContext, 1 + HashLength);
                key = LabeledDerive(
                    sharedSecret,
                    "key",
                    keyScheduleContext,
                    HpkeKeyLength,
                    suiteId);
                nonce = LabeledDerive(
                    sharedSecret,
                    "base_nonce",
                    keyScheduleContext,
                    HpkeNonceLength,
                    suiteId);
                return new HpkeContext(key, nonce);
            }
            catch
            {
                ZeroIfPresent(ref key);
                ZeroIfPresent(ref nonce);
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pskIdHash);
                CryptographicOperations.ZeroMemory(infoHash);
                CryptographicOperations.ZeroMemory(keyScheduleContext);
            }
        }

        private static byte[] LabeledExtract(
            string label,
            ReadOnlySpan<byte> inputKeyMaterial,
            ReadOnlySpan<byte> suiteId)
        {
            var labeledInput = CreateLabeledExtractInput(label, inputKeyMaterial, suiteId);
            try
            {
                return HMACSHA256.HashData(emptyHashKey, labeledInput);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(labeledInput);
            }
        }

        private static byte[] LabeledDerive(
            byte[] sharedSecret,
            string label,
            ReadOnlySpan<byte> context,
            int outputLength,
            ReadOnlySpan<byte> suiteId)
        {
            var labeledInput = CreateLabeledExtractInput("secret", empty, suiteId);
            var labeledInfo = CreateLabeledInfo(label, context, outputLength, suiteId);
            try
            {
                return Hkdf.DeriveKey(
                    HashAlgorithmName.SHA256,
                    labeledInput,
                    sharedSecret,
                    labeledInfo,
                    outputLength);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(labeledInput);
                CryptographicOperations.ZeroMemory(labeledInfo);
            }
        }

        private static byte[] CreateLabeledExtractInput(
            string label,
            ReadOnlySpan<byte> inputKeyMaterial,
            ReadOnlySpan<byte> suiteId)
        {
            var labelBytes = Encoding.ASCII.GetBytes(label);
            var labeledInput = new byte[
                hpkePrefix.Length + suiteId.Length + labelBytes.Length +
                inputKeyMaterial.Length];
            var offset = 0;
            hpkePrefix.CopyTo(labeledInput, offset);
            offset += hpkePrefix.Length;
            suiteId.CopyTo(labeledInput.AsSpan(offset));
            offset += suiteId.Length;
            labelBytes.CopyTo(labeledInput, offset);
            offset += labelBytes.Length;
            inputKeyMaterial.CopyTo(labeledInput.AsSpan(offset));
            return labeledInput;
        }

        private static byte[] CreateLabeledInfo(
            string label,
            ReadOnlySpan<byte> context,
            int outputLength,
            ReadOnlySpan<byte> suiteId)
        {
            var labelBytes = Encoding.ASCII.GetBytes(label);
            var labeledInfo = new byte[
                sizeof(ushort) + hpkePrefix.Length + suiteId.Length +
                labelBytes.Length + context.Length];
            BinaryPrimitives.WriteUInt16BigEndian(
                labeledInfo.AsSpan(0, sizeof(ushort)),
                (ushort)outputLength);
            var offset = sizeof(ushort);
            hpkePrefix.CopyTo(labeledInfo, offset);
            offset += hpkePrefix.Length;
            suiteId.CopyTo(labeledInfo.AsSpan(offset));
            offset += suiteId.Length;
            labelBytes.CopyTo(labeledInfo, offset);
            offset += labelBytes.Length;
            context.CopyTo(labeledInfo.AsSpan(offset));
            return labeledInfo;
        }

        private static void ZeroIfPresent(ref byte[]? value)
        {
            if (value is not null)
            {
                CryptographicOperations.ZeroMemory(value);
                value = null;
            }
        }

        private sealed class HpkeContext : IDisposable
        {
            private byte[]? key;
            private byte[]? nonce;

            internal HpkeContext(byte[] key, byte[] nonce)
            {
                this.key = key;
                this.nonce = nonce;
            }

            internal byte[] Key
            {
                get => this.key ?? throw new ObjectDisposedException(nameof(HpkeContext));
            }

            internal byte[] Nonce
            {
                get => this.nonce ?? throw new ObjectDisposedException(nameof(HpkeContext));
            }

            public void Dispose()
            {
                ZeroIfPresent(ref this.key);
                ZeroIfPresent(ref this.nonce);
            }
        }
    }
}
