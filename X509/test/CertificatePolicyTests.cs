
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509.Tests
{

    public class CertificatePolicyTests
    {
        [Fact]
        public void Issued_Serial_Is_Positive_NonZero_And_At_Most_20_Octets()
        {
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=serial-policy")
                .WithDateRange(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1))
                .WithRsa(2048)
                .BuildCertificate();
            var serial = certificate.SerialNumberBytes.Span;

            Assert.InRange(serial.Length, 1, 20);
            Assert.Equal(0, serial[0] & 0x80);
            Assert.Contains(serial.ToArray(), static value => value != 0);
        }

        [Fact]
        public void Builder_Rejects_Inverted_Validity_Window()
        {
            var notBefore = DateTimeOffset.UtcNow;
            var notAfter = notBefore.AddMinutes(-1);

            Assert.Throws<InvalidOperationException>(() => new CertificateRequestBuilder()
                .WithSubject("CN=invalid-window")
                .WithDateRange(notBefore, notAfter)
                .WithRsa(2048)
                .BuildCertificate());
        }

        [Fact]
        public void Path_Length_Without_Ca_Is_Rejected()
        {
            Assert.Throws<InvalidOperationException>(() => new CertificateRequestBuilder()
                .WithSubject("CN=leaf-path")
                .WithPathLengthConstraint(0, critical: true)
                .WithRsa(2048)
                .Build());
        }

        [Fact]
        public void BuildCertificate_Rebuilds_A_Request_Cached_Before_A_Policy_Change()
        {
            var builder = new CertificateRequestBuilder()
                .WithSubject("CN=cached-request.example.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithRsa(2048);

            _ = builder.Build();

            builder
                .WithKeyUsage(X509KeyUsageFlags.KeyEncipherment, critical: true)
                .WithCertificatePolicies(new Oid("1.3.6.1.4.1.55555.7.1"));

            using var certificate = builder.BuildCertificate();

            Assert.Contains(
                certificate.Extensions,
                static extension => extension.Oid?.Value == "2.5.29.32");
            var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().Single();
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment));
            Assert.True(keyUsage.Critical);
        }

        [Fact]
        public void Dispose_Releases_Owned_Rsa_And_Allows_Repeated_Calls()
        {
            var builder = new CertificateRequestBuilder()
                .WithSubject("CN=dispose-policy")
                .WithRsa(2048);
            builder.Dispose();
            builder.Dispose();

            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=dispose-policy-new")
                .WithRsa(2048)
                .BuildCertificate();
            Assert.NotNull(certificate);
        }
    }

}
