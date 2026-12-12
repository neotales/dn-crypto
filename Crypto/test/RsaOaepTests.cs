using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Crypto.Tests
{

    public class RsaOaepTests
    {
        private const string Modulus =
            "b8e814a25ca64c8de16f73849a78c8b13bb086a407301604f674efb588ee7b996b1b6a2968625a2548e9ab01ce6a3699907e303c8a02c9e40ea36bd6d8b2a74b1ee98fa8835a480dfc751fddc490e5a46707095356316587fc339196e4d7db70c7feae50a1263dedd589bec009624193c7de4793dcdf830be3256c70de1f02f7a7d3503035fcb9625c40abb7445470203902ea045f337d31fcd28506e46cd65560949f08cd90fedaabbcb6615b884737d3f5ad01e67cc0c2997af3328b3c80d5ee0a9aa40a9119bd7594fcfe2324728ea9a8f839e663467a0c44915d0275e34cf1c9605ad317c4573f57c85fd7e19e82cc6f77314e8db47a908a57e3e4418e45";

        private const string PrivateExponent =
            "4af58aa7e7776341814a7542247d229ef6dbb1397dd0789cba6cdd60728a7b80ce72e6aeb2aa6c710105f9555a20a4d1cc49dbb42f1ec249b9c5764a3abef222f9fd2547e3380e4ddd327e20a1373c61518300bcd00c6664a251258c4e6953847d0f3a0b65c8e3022fb70fa53a28a2fd0de18692e2cf99889024f3b92dd2d49870a5de6f11827feade31bdc8889148968fad08b794007f68524a3bbce886dee240cb18f0b14e22ebfe5b04a4f1a73c9ed56adc0881b9aca2a02a776a2df2843b3cca528c8dca70db0a72baa978e8e11ef833f298403003de5820cf6d54d58de1753aac48aae6911a55f9d393a829fd4169799365b7a4015c5911277937bb1501";

        private const string PublicExponent = "010001";

        private const string Message1 = "6628194e12073db03ba94cda9ef9532397d50dba79b987004afefe34";

        private const string Ciphertext1 =
            "6afdbc76de74458198a9c890cc5abb52580af01c2096036dca104d67f96a05de682da5c26970a808343527440aa80b9d043045d7983f442a3d376e5b039bcfb96c1b5fd0e46b5fff85646273293ced5e7272993850017f24f6133591d5c9788781a9952873ebfc45ad4d34fff2b4e9ababf49d9f9a3d7726bdce3eb2feb545db5cfef0b183bd55735a2d356b4278c5580ce0e4cfd21a0a3ad3b225de388fcfd688394710f97d5a3933e01d434fcff732542390f8915d5d291780ed63d425c0bea5bb0ad25aae3a70355e3f45a443ea111b80515b743d5bd226d339dc7516ce6c41414a0aa978198bc6762f443e957c7be5edbd25fcdd226c5d967fa05d7c9079";

        private const string Message2 = "750c4047f547e8e41411856523298ac9bae245efaf1397fbe56f9dd5";

        private const string Ciphertext2 =
            "73c5460ddb0b66f76c7ffa9f413c7be486d801dcc9e7dccf3fada2f567e40936d21670f050245cac41af90785ab60396eb4b535525eace1c869f4156d1c362736e7970df8252ddfd59ab6ef664a8b414daaf6d5205eb63b9c93ac97801c9a7e8ac5b26150c56714fa745d0399de6cbefded0df40b3e274ab1333eb66dc662c9eb1cf202a2596161bda08cc997d2acdbcd5bf230029eb14e0214cdf79bb91bc11ce896d8a1b3be26ace58914f8ae28b195b6ba881d5ef9cf7d47402446fa5c1ae6325974517ce0cad36c87f149c80c4a8ef37a33029a5499076f222e1bed208c290100aac933673236dcb37abda27820a70754c7856045e65bff3e143ec430c58";

        [Fact]
        public void Decrypts_Rfc8017_Sha256_Vectors()
        {
            var key = CreateKey();

            Assert.Equal(
                Convert.FromHexString(Message1),
                RsaOaep.Decrypt(Convert.FromHexString(Ciphertext1), key, HashAlgorithmName.SHA256, []));
            Assert.Equal(
                Convert.FromHexString(Message2),
                RsaOaep.Decrypt(Convert.FromHexString(Ciphertext2), key, HashAlgorithmName.SHA256, []));
        }

        [Fact]
        public void Rejects_A_Wrong_Label_Without_Returning_Plaintext()
        {
            var key = CreateKey();
            var ciphertext = Convert.FromHexString(Ciphertext1);

            Assert.False(RsaOaep.TryDecrypt(
                ciphertext,
                key,
                HashAlgorithmName.SHA256,
                "wrong label"u8,
                out var plaintext));
            Assert.Null(plaintext);
        }

        [Fact]
        public void Encrypt_And_Decrypt_With_An_Explicit_Label()
        {
            using var rsa = RSA.Create(2048);
            var publicKey = rsa.ExportParameters(false);
            var privateKey = rsa.ExportParameters(true);
            var message = "labeled OAEP"u8.ToArray();

            var ciphertext = RsaOaep.Encrypt(
                message,
                publicKey,
                HashAlgorithmName.SHA256,
                "age label"u8);

            Assert.Equal(
                message,
                RsaOaep.Decrypt(
                    ciphertext,
                    privateKey,
                    HashAlgorithmName.SHA256,
                    "age label"u8));
        }

        [Fact]
        public void Private_Operation_Round_Trips_A_Valid_Ciphertext()
        {
            var key = CreateKey();
            var message = "blinded private operation"u8.ToArray();

            var ciphertext = RsaOaep.Encrypt(
                message,
                key,
                HashAlgorithmName.SHA256,
                "blinded label"u8);

            Assert.Equal(
                message,
                RsaOaep.Decrypt(
                    ciphertext,
                    key,
                    HashAlgorithmName.SHA256,
                    "blinded label"u8));
        }

        [Fact]
        public void Rejects_Nonzero_Padding_Before_The_Separator()
        {
            var key = CreateKey();
            var ciphertext = CreateCiphertextWithInvalidPadding(key);

            Assert.False(RsaOaep.TryDecrypt(
                ciphertext,
                key,
                HashAlgorithmName.SHA256,
                [],
                out var plaintext));
            Assert.Null(plaintext);
            Assert.Throws<CryptographicException>(() => RsaOaep.Decrypt(
                ciphertext,
                key,
                HashAlgorithmName.SHA256,
                []));
        }

        private static byte[] CreateCiphertextWithInvalidPadding(RSAParameters key)
        {
            const int modulusLength = 256;
            const int hashLength = 32;
            const int dataBlockLength = modulusLength - hashLength - 1;

            var dataBlock = new byte[dataBlockLength];
            SHA256.HashData(ReadOnlySpan<byte>.Empty).CopyTo(dataBlock, 0);

            // A padding byte must be zero before the 0x01 separator. This value is
            // nonzero but has its least-significant bit clear, which a check that
            // masks it to one bit would accept.
            dataBlock[hashLength] = 0x02;
            dataBlock[dataBlockLength - 2] = 0x01;
            dataBlock[dataBlockLength - 1] = 0x5A;

            var seed = new byte[hashLength];
            Array.Fill(seed, (byte)0x42);
            var dataBlockMask = Mgf1(seed, dataBlockLength);
            for (var index = 0; index < dataBlockLength; index++)
            {
                dataBlock[index] ^= dataBlockMask[index];
            }

            var encoded = new byte[modulusLength];
            seed.CopyTo(encoded, 1);
            dataBlock.CopyTo(encoded, 1 + hashLength);
            var seedMask = Mgf1(dataBlock, hashLength);
            for (var index = 0; index < hashLength; index++)
            {
                encoded[1 + index] ^= seedMask[index];
            }

            var value = new BigInteger(encoded, isUnsigned: true, isBigEndian: true);
            var exponent = new BigInteger(key.Exponent, isUnsigned: true, isBigEndian: true);
            var modulus = new BigInteger(key.Modulus, isUnsigned: true, isBigEndian: true);
            var result = BigInteger.ModPow(value, exponent, modulus);

            var ciphertext = new byte[modulusLength];
            var resultBytes = result.ToByteArray(isUnsigned: true, isBigEndian: true);
            resultBytes.CopyTo(ciphertext, modulusLength - resultBytes.Length);
            return ciphertext;
        }

        private static byte[] Mgf1(ReadOnlySpan<byte> seed, int length)
        {
            var output = new byte[length];
            Span<byte> counter = stackalloc byte[4];
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var offset = 0;
            var counterValue = 0u;
            while (offset < length)
            {
                BinaryPrimitives.WriteUInt32BigEndian(counter, counterValue++);
                hash.AppendData(seed);
                hash.AppendData(counter);
                var block = hash.GetHashAndReset();
                var count = Math.Min(block.Length, length - offset);
                block.AsSpan(0, count).CopyTo(output.AsSpan(offset));
                offset += count;
            }

            return output;
        }

        private static RSAParameters CreateKey()
        {
            return new RSAParameters
            {
                D = Convert.FromHexString(PrivateExponent),
                Exponent = Convert.FromHexString(PublicExponent),
                Modulus = Convert.FromHexString(Modulus),
            };
        }
    }
}
