using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509.Tests
{
    public class CertificateOwnershipTests
    {
        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public void Self_signed_certificate_retains_subject_key_after_builder_disposal(bool ecdsa, bool explicitSerial)
        {
            var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=ownership");
            SetKey(builder, ecdsa);
            if (explicitSerial)
                builder.WithSerialNumber(42);
            using var certificate = builder.BuildCertificate();
            builder.Dispose();

            Assert.True(certificate.HasPrivateKey);
            AssertUsablePrivateKey(certificate, ecdsa);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Issued_certificate_retains_subject_key_and_issuer_remains_caller_owned(bool ecdsa)
        {
            using var issuerBuilder = new CertificateRequestBuilder();
            issuerBuilder.WithSubject("CN=issuer").AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign);
            SetKey(issuerBuilder, ecdsa);
            using var issuer = issuerBuilder.BuildCertificate();
            var subjectBuilder = new CertificateRequestBuilder();
            subjectBuilder.WithSubject("CN=subject").WithIssuer(issuer);
            SetKey(subjectBuilder, ecdsa);
            using var certificate = subjectBuilder.BuildCertificate();
            subjectBuilder.Dispose();

            Assert.True(certificate.HasPrivateKey);
            AssertUsablePrivateKey(certificate, ecdsa);
            Assert.True(issuer.HasPrivateKey);
            AssertUsablePrivateKey(issuer, ecdsa);
        }

        [Fact]
        public void Issuer_without_private_key_is_rejected_without_transferring_ownership()
        {
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=issuer").AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithRsa(2048);
            using var issuer = builder.BuildCertificate();
            using var publicOnly = X509CertificateLoader.LoadCertificate(issuer.Export(X509ContentType.Cert));
            Assert.False(publicOnly.HasPrivateKey);
            using var subjectBuilder = new CertificateRequestBuilder();
            Assert.Throws<ArgumentException>(() => subjectBuilder.WithIssuer(publicOnly));
            Assert.False(publicOnly.HasPrivateKey);
            Assert.True(issuer.HasPrivateKey);
        }

        private static void SetKey(CertificateRequestBuilder builder, bool ecdsa)
        {
            if (ecdsa)
                builder.WithECDsa(256);
            else
                builder.WithRsa(2048);
        }

        private static void AssertUsablePrivateKey(X509Certificate2 certificate, bool ecdsa)
        {
            byte[] message = [1, 2, 3, 4];
            if (ecdsa)
            {
                using var privateKey = certificate.GetECDsaPrivateKey();
                using var publicKey = certificate.GetECDsaPublicKey();
                Assert.NotNull(privateKey);
                Assert.NotNull(publicKey);
                var signature = privateKey.SignData(message, HashAlgorithmName.SHA256);
                Assert.True(publicKey.VerifyData(message, signature, HashAlgorithmName.SHA256));
                AssertExportableWhereSupported(privateKey);
            }
            else
            {
                using var privateKey = certificate.GetRSAPrivateKey();
                using var publicKey = certificate.GetRSAPublicKey();
                Assert.NotNull(privateKey);
                Assert.NotNull(publicKey);
                var signature = privateKey.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Assert.True(publicKey.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                AssertExportableWhereSupported(privateKey);
            }
        }

        private static void AssertExportableWhereSupported(AsymmetricAlgorithm key)
        {
            byte[] exported;
            try
            {
                exported = key.ExportPkcs8PrivateKey();
            }
            catch (PlatformNotSupportedException)
            {
                return;
            }
            catch (CryptographicException)
            {
                // A provider may deliberately mark its private keys non-exportable.
                return;
            }

            try
            {
                Assert.NotEmpty(exported);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(exported);
            }
        }
    }
}
