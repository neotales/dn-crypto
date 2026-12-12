using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class ParserFuzzTests
    {
        [Fact]
        public void ValidateDer_DeterministicMutations_StayWithinBoundedFailureSurface()
        {
            var der = Convert.FromHexString(
                "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3"
                + "daa62325af021a68f707511a");

            BoundedParserCorpus.MutateBytes(
                der,
                seed: 3441,
                mutated =>
            {
                try
                {
                    PemCodec.ValidateDer(mutated);
                }
                catch (ArgumentException)
                {
                }
            });
        }

        [Fact]
        public void Ed25519PublicKey_Import_DeterministicMutations_StayBounded()
        {
            var publicKey = Convert.FromHexString(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            var pem = Ed25519PublicKey.ExportPublicKeyPem(publicKey);

            BoundedParserCorpus.MutateText(
                pem,
                seed: 3442,
                mutated =>
            {
                try
                {
                    var imported = Ed25519PublicKey.ImportPublicKeyPem(mutated);
                    CryptographicOperations.ZeroMemory(imported);
                }
                catch (ArgumentException)
                {
                }
            });
        }

        [Fact]
        public void Ed25519PrivateKey_Import_DeterministicMutations_StayBounded()
        {
            var pem = Ed25519PrivateKey.GeneratePrivateKeyPem();

            BoundedParserCorpus.MutateText(
                pem,
                seed: 3443,
                mutated =>
            {
                try
                {
                    var seed = Ed25519PrivateKey.ImportPrivateKeyPem(mutated);
                    CryptographicOperations.ZeroMemory(seed);
                }
                catch (ArgumentException)
                {
                }
            });
        }

        [Fact]
        public void RsaPrivateKey_Import_DeterministicMutations_StayBounded()
        {
            var pem = RsaPrivateKey.GeneratePrivateKeyPem(2048);

            BoundedParserCorpus.MutateText(
                pem,
                seed: 3444,
                mutated =>
            {
                try
                {
                    using var key = RsaPrivateKey.ImportPrivateKeyPem(mutated);
                }
                catch (ArgumentException)
                {
                }
                catch (CryptographicException)
                {
                }
            });
        }

        [Fact]
        public void AesKeyWrap_Unwrap_DeterministicMutations_StayBounded()
        {
            var keyEncryptionKey = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
            var wrapped = Convert.FromHexString(
                "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");

            BoundedParserCorpus.MutateBytes(
                wrapped,
                seed: 3445,
                mutated =>
            {
                try
                {
                    var accepted = KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrap, keyEncryptionKey, mutated, out var keyData);
                    CryptographicOperations.ZeroMemory(keyData);
                    _ = accepted;
                }
                catch (ArgumentException)
                {
                }
            });
        }

        [Fact]
        public void AesKeyWrapWithPadding_Unwrap_DeterministicMutations_StayBounded()
        {
            var keyEncryptionKey = Convert.FromHexString(
                "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
            var wrapped = Convert.FromHexString("AFBEB0F07DFBF5419200F2CCB50BB24F");

            BoundedParserCorpus.MutateBytes(
                wrapped,
                seed: 3446,
                mutated =>
            {
                try
                {
                    var accepted = KeyWrap.TryUnwrap(KeyWrapAlgorithm.AesKeyWrapWithPadding, keyEncryptionKey, mutated, out var keyData);
                    CryptographicOperations.ZeroMemory(keyData);
                    _ = accepted;
                }
                catch (ArgumentException)
                {
                }
            });
        }
    }

}
