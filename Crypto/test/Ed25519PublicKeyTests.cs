using System.Formats.Asn1;

namespace Neotales.Crypto.Tests
{

    public class Ed25519PublicKeyTests
    {
        private static readonly byte[] publicKey = Convert.FromHexString(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

        [Fact]
        public void Export_And_Import_RoundTrip_Rfc8410_Spki()
        {
            var pem = Ed25519PublicKey.ExportPublicKeyPem(publicKey);
            var imported = Ed25519PublicKey.ImportPublicKeyPem(pem);

            Assert.Equal(publicKey, imported);
            Assert.Equal(
                "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f7075"
                    + "11a",
                Convert.ToHexString(PemCodec.DecodeDer(pem, "PUBLIC KEY")).ToLowerInvariant());
        }

        [Fact]
        public void Import_Rejects_Algorithm_Oid_Mismatch()
        {
            var der = BuildSpki("1.2.840.113549.1.1.1", publicKey);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Import(der);
            });
        }

        [Fact]
        public void Import_Rejects_Algorithm_Null_Parameters()
        {
            var der = BuildSpkiWithNullParameters(publicKey);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Import(der);
            });
        }

        [Fact]
        public void Import_Rejects_Nonzero_Unused_Bits()
        {
            var der = BuildSpkiWithBitString(publicKey, 1);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Import(der);
            });
        }

        [Theory]
        [InlineData(31)]
        [InlineData(33)]
        public void Import_Rejects_Wrong_Public_Key_Length(int length)
        {
            var der = BuildSpki(new byte[length]);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Import(der);
            });
        }

        [Fact]
        public void Import_Rejects_Trailing_Der()
        {
            var validDer = BuildSpki(publicKey);
            var der = new byte[validDer.Length + 1];
            validDer.CopyTo(der, 0);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Import(der);
            });
        }

        [Fact]
        public void Import_Rejects_A_Second_Pem_Block()
        {
            var pem = Ed25519PublicKey.ExportPublicKeyPem(publicKey);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Ed25519PublicKey.ImportPublicKeyPem(pem + pem);
            });
        }

        [Fact]
        public void Import_Rejects_A_Label_Mismatch()
        {
            var der = BuildSpki(publicKey);
            var pem = PemCodec.Encode("PRIVATE KEY", der);

            Assert.Throws<ArgumentException>(() =>
            {
                _ = Ed25519PublicKey.ImportPublicKeyPem(pem);
            });
        }

        [Fact]
        public void Export_Rejects_Invalid_Public_Key()
        {
            Assert.Throws<ArgumentException>(() =>
                Ed25519PublicKey.ExportPublicKeyPem(new byte[32]));
        }

        private static byte[] BuildSpki(ReadOnlySpan<byte> publicKey)
        {
            return BuildSpkiWithBitString(publicKey, 0);
        }

        private static byte[] BuildSpki(string oid, ReadOnlySpan<byte> publicKey)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.PushSequence();
            writer.WriteObjectIdentifier(oid);
            writer.PopSequence();
            writer.WriteBitString(publicKey);
            writer.PopSequence();
            return writer.Encode();
        }

        private static byte[] BuildSpkiWithNullParameters(ReadOnlySpan<byte> publicKey)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.PushSequence();
            writer.WriteObjectIdentifier("1.3.101.112");
            writer.WriteNull();
            writer.PopSequence();
            writer.WriteBitString(publicKey);
            writer.PopSequence();
            return writer.Encode();
        }

        private static byte[] BuildSpkiWithBitString(ReadOnlySpan<byte> publicKey, int unusedBitCount)
        {
            var writer = new AsnWriter(AsnEncodingRules.DER);
            writer.PushSequence();
            writer.PushSequence();
            writer.WriteObjectIdentifier("1.3.101.112");
            writer.PopSequence();
            writer.WriteBitString(publicKey, unusedBitCount);
            writer.PopSequence();
            return writer.Encode();
        }

        private static byte[] Import(ReadOnlySpan<byte> der)
        {
            var pem = PemCodec.Encode("PUBLIC KEY", der);
            return Ed25519PublicKey.ImportPublicKeyPem(pem);
        }
    }

}
