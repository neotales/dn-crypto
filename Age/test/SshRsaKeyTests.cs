using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;

namespace Neotales.Age.Tests
{

    public class SshRsaKeyTests
    {
        [Fact]
        public void ExportPublicKey_Produces_An_Age_Recipient()
        {
            using var rsa = CreateRsa();
            var key = SshRsaKey.ExportPublicKey(rsa);

            var recipient = AgeRecipient.FromSshPublicKey(key);
            Assert.Equal("ssh-rsa", recipient.Kind);
        }

        [Fact]
        public void FromSshPrivateKey_Dispatches_Pkcs1_And_Pkcs8_Rsa()
        {
            using var rsa = CreateRsa();
            var publicKey = SshRsaKey.ExportPublicKey(rsa);
            var recipient = AgeRecipient.FromSshPublicKey(publicKey);
            var identities = new[]
            {
                AgeIdentity.FromSshPrivateKey(rsa.ExportRSAPrivateKeyPem()),
                AgeIdentity.FromSshPrivateKey(rsa.ExportPkcs8PrivateKeyPem()),
            };

            foreach (var identity in identities)
            {
                using var encrypted = new MemoryStream();
                AgeFile.Encrypt(new MemoryStream("rsa"u8.ToArray()), encrypted, [recipient]);
                encrypted.Position = 0;
                using var output = new MemoryStream();
                AgeFile.Decrypt(encrypted, output, [identity]);
                Assert.Equal("rsa"u8.ToArray(), output.ToArray());
            }
        }

        [Fact]
        public void FromSshPublicKey_Rejects_Unsupported_Key_Type()
        {
            Assert.Throws<FormatException>(
                () => AgeRecipient.FromSshPublicKey("ssh-dss AAAAB3NzaC1kc3MA"));
        }

        [Theory]
        [InlineData(2041, false)]
        [InlineData(2047, false)]
        [InlineData(2048, true)]
        public void RSA_Key_Size_Boundary_Is_Enforced(int bits, bool accepted)
        {
            var value = new BigInteger(1) << (bits - 1);
            var parameters = new RSAParameters
            {
                Exponent = [0x01, 0x00, 0x01],
                Modulus = value.ToByteArray(isUnsigned: true, isBigEndian: true),
            };

            if (accepted)
            {
                SshRsaKey.ValidateKeySize(parameters);
            }
            else
            {
                Assert.Throws<CryptographicException>(() => SshRsaKey.ValidateKeySize(parameters));
            }
        }

        [Fact]
        public void FromSshPublicKey_Rejects_Modulus_Over_16384_Bits()
        {
            var parameters = CreatePublicParameters(16385);
            var publicKey = BuildPublicKeyText(parameters);

            var exception = Assert.Throws<CryptographicException>(
                () => AgeRecipient.FromSshPublicKey(publicKey));

            Assert.Contains("16384", exception.Message);
        }

        [Fact]
        public void FromSshPublicKey_Accepts_Modulus_At_16384_Bit_Bound()
        {
            var parameters = CreatePublicParameters(16384);
            var publicKey = BuildPublicKeyText(parameters);

            var recipient = AgeRecipient.FromSshPublicKey(publicKey);

            Assert.Equal("ssh-rsa", recipient.Kind);
        }

        [Fact]
        public void FromSshPrivateKey_Rejects_Modulus_Over_16384_Bits()
        {
            var p = BigInteger.One << 8192;
            var q = BigInteger.One << 8192;
            var parameters = CreatePrivateParameters(p * q, p, q);
            var privateKey = BuildOpenSshPrivateKey(parameters);

            var exception = Assert.Throws<CryptographicException>(
                () => AgeIdentity.FromSshPrivateKey(privateKey));

            Assert.Contains("modulus", exception.Message);
        }

        [Fact]
        public void FromSshPrivateKey_Rejects_Prime_Over_8192_Bits()
        {
            var p = BigInteger.One << 8192;
            var q = BigInteger.One << 8191;
            var parameters = CreatePrivateParameters(p * q, p, q);
            var privateKey = BuildOpenSshPrivateKey(parameters);

            var exception = Assert.Throws<CryptographicException>(
                () => AgeIdentity.FromSshPrivateKey(privateKey));

            Assert.Contains("prime", exception.Message);
        }

        private static RSA CreateRsa()
        {
            while (true)
            {
                var rsa = RSA.Create(2048);
                if (SshRsaKey.GetModulusBitLength(rsa.ExportParameters(false)) >= 2048)
                    return rsa;

                rsa.Dispose();
            }
        }

        private static RSAParameters CreatePublicParameters(int bits)
        {
            var modulus = (BigInteger.One << (bits - 1)) | BigInteger.One;
            return new RSAParameters
            {
                Exponent = [0x01, 0x00, 0x01],
                Modulus = ToUnsignedBytes(modulus),
            };
        }

        private static RSAParameters CreatePrivateParameters(
            BigInteger modulus,
            BigInteger p,
            BigInteger q)
        {
            return new RSAParameters
            {
                Modulus = ToUnsignedBytes(modulus),
                Exponent = [0x01, 0x00, 0x01],
                D = [0x01],
                InverseQ = [0x01],
                P = ToUnsignedBytes(p),
                Q = ToUnsignedBytes(q),
            };
        }

        private static string BuildPublicKeyText(RSAParameters parameters)
        {
            return "ssh-rsa " + Convert.ToBase64String(SshRsaKey.BuildWireKey(parameters));
        }

        private static string BuildOpenSshPrivateKey(RSAParameters parameters)
        {
            using var privateBlob = new MemoryStream();
            WriteUInt32(privateBlob, 0);
            WriteUInt32(privateBlob, 0);
            SshRsaKey.WriteString(privateBlob, "ssh-rsa"u8);
            WriteMpint(privateBlob, parameters.Modulus!);
            WriteMpint(privateBlob, parameters.Exponent!);
            WriteMpint(privateBlob, parameters.D!);
            WriteMpint(privateBlob, parameters.InverseQ!);
            WriteMpint(privateBlob, parameters.P!);
            WriteMpint(privateBlob, parameters.Q!);
            SshRsaKey.WriteString(privateBlob, "test"u8);
            for (var index = 1; index <= 8; index++)
                privateBlob.WriteByte((byte)index);

            using var file = new MemoryStream();
            file.Write("openssh-key-v1\0"u8);
            SshRsaKey.WriteString(file, "none"u8);
            SshRsaKey.WriteString(file, "none"u8);
            SshRsaKey.WriteString(file, []);
            WriteUInt32(file, 1);
            SshRsaKey.WriteString(file, SshRsaKey.BuildWireKey(parameters));
            SshRsaKey.WriteString(file, privateBlob.ToArray());

            return "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
                Convert.ToBase64String(file.ToArray()) +
                "\n-----END OPENSSH PRIVATE KEY-----\n";
        }

        private static void WriteUInt32(Stream stream, uint value)
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
            stream.Write(bytes);
        }

        private static void WriteMpint(Stream stream, ReadOnlySpan<byte> value)
        {
            var start = 0;
            while (start < value.Length - 1 && value[start] == 0)
                start++;

            if ((value[start] & 0x80) == 0)
            {
                SshRsaKey.WriteString(stream, value[start..]);
                return;
            }

            var prefixed = new byte[value.Length - start + 1];
            value[start..].CopyTo(prefixed.AsSpan(1));
            SshRsaKey.WriteString(stream, prefixed);
        }

        private static byte[] ToUnsignedBytes(BigInteger value)
        {
            return value.ToByteArray(isUnsigned: true, isBigEndian: true);
        }
    }
}
