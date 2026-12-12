using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509.Tests
{

    public class CertificateChainTests
    {
        [Fact]
        public void Create_SelfSigned_Root_CA()
        {
            using var rootCa = new CertificateRequestBuilder()
                .WithSubject("CN=Test Root CA, O=Test Organization, C=US")
                .AsCertificateAuthority()
                .WithPathLengthConstraint(1, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication)
                .WithRsa(4096)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(20))
                .BuildCertificate();

            Assert.NotNull(rootCa);
            Assert.Equal("CN=Test Root CA, O=Test Organization, C=US", rootCa.Subject);
            Assert.Equal("CN=Test Root CA, O=Test Organization, C=US", rootCa.Issuer);
            Assert.True(rootCa.HasPrivateKey);

            var basicConstraints = rootCa.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.True(basicConstraints.CertificateAuthority);
            Assert.True(basicConstraints.HasPathLengthConstraint);
            Assert.Equal(1, basicConstraints.PathLengthConstraint);

            var keyUsage = rootCa.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(keyUsage);
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.CrlSign));
        }

        [Fact]
        public void Create_Intermediate_CA_Signed_By_Root()
        {
            using var rootCa = CreateRootCa();

            using var intermediateCa = new CertificateRequestBuilder()
                .WithSubject("CN=Test Intermediate CA, O=Test Organization, C=US")
                .WithIssuer(rootCa)
                .AsCertificateAuthority()
                .WithPathLengthConstraint(0, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign)
                .WithRsa(4096)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(10))
                .BuildCertificate();

            Assert.NotNull(intermediateCa);
            Assert.Equal("CN=Test Intermediate CA, O=Test Organization, C=US", intermediateCa.Subject);
            Assert.Equal("CN=Test Root CA, O=Test Organization, C=US", intermediateCa.Issuer);
            Assert.True(intermediateCa.HasPrivateKey);

            var basicConstraints = intermediateCa.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.True(basicConstraints.CertificateAuthority);
            Assert.True(basicConstraints.HasPathLengthConstraint);
            Assert.Equal(0, basicConstraints.PathLengthConstraint);

            var authorityKeyIdentifier = intermediateCa.Extensions
                .FirstOrDefault(e => e.Oid?.Value == Oids.AuthorityKeyIdentifier);
            Assert.NotNull(authorityKeyIdentifier);
        }

        [Fact]
        public void Create_Server_Certificate_Signed_By_Intermediate()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);

            using var serverCert = new CertificateRequestBuilder()
                .WithSubject("CN=test.example.com, O=Test Organization, C=US")
                .WithIssuer(intermediateCa)
                .WithDnsNames("test.example.com", "www.example.com", "localhost")
                .WithIpAddresses(IPAddress.Parse("127.0.0.1"), IPAddress.Parse("::1"))
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication, EnhancedKeyUsageOids.ClientAuthentication)
                .WithRsa(2048)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(2))
                .BuildCertificate();

            Assert.NotNull(serverCert);
            Assert.Equal("CN=test.example.com, O=Test Organization, C=US", serverCert.Subject);
            Assert.Equal("CN=Test Intermediate CA, O=Test Organization, C=US", serverCert.Issuer);
            Assert.True(serverCert.HasPrivateKey);

            var basicConstraints = serverCert.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.False(basicConstraints.CertificateAuthority);

            var keyUsage = serverCert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(keyUsage);
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature));
            Assert.True(keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyEncipherment));

            var eku = serverCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(eku);
            var oids = eku.EnhancedKeyUsages;
            Assert.True(oids.OfType<Oid>().Any(o => o.Value == Oids.ServerAuthentication), "ServerAuthentication EKU not found");
            Assert.True(oids.OfType<Oid>().Any(o => o.Value == Oids.ClientAuthentication), "ClientAuthentication EKU not found");

            var san = serverCert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            Assert.NotNull(san);
        }

        [Fact]
        public void Create_Server_Certificate_With_Wildcard_San_Dns()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);

            using var wildcardCert = new CertificateRequestBuilder()
                .WithSubject("CN=*.test.com, O=Test Organization, C=US")
                .WithIssuer(intermediateCa)
                .WithDnsNames("*.test.com", "test.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication)
                .WithRsa(2048)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(2))
                .BuildCertificate();

            Assert.NotNull(wildcardCert);
            Assert.Equal("CN=*.test.com, O=Test Organization, C=US", wildcardCert.Subject);
            Assert.True(wildcardCert.HasPrivateKey);

            var san = wildcardCert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            Assert.NotNull(san);
            Assert.Contains("*.test.com", san.EnumerateDnsNames());
            Assert.Contains("test.com", san.EnumerateDnsNames());

            var eku = wildcardCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(eku);
            Assert.Contains(eku.EnhancedKeyUsages.OfType<Oid>(), static oid => oid.Value == Oids.ServerAuthentication);

            AssertValidChain(wildcardCert, intermediateCa, rootCa);
        }

        [Fact]
        public void Create_Device_Certificate_Signed_By_Intermediate()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);

            using var deviceCert = new CertificateRequestBuilder()
                .WithSubject("CN=device-001, OU=Devices, O=Test Organization, C=US")
                .WithIssuer(intermediateCa)
                .WithDnsNames("device-001.local")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ClientAuthentication)
                .WithRsa(2048)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(5))
                .BuildCertificate();

            Assert.NotNull(deviceCert);
            Assert.Equal("CN=device-001, OU=Devices, O=Test Organization, C=US", deviceCert.Subject);
            Assert.Equal("CN=Test Intermediate CA, O=Test Organization, C=US", deviceCert.Issuer);
            Assert.True(deviceCert.HasPrivateKey);

            var basicConstraints = deviceCert.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.False(basicConstraints.CertificateAuthority);

            var eku = deviceCert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(eku);
            var oids = eku.EnhancedKeyUsages;
            Assert.True(oids.OfType<Oid>().Any(o => o.Value == Oids.ClientAuthentication), "ClientAuthentication EKU not found");
        }

        [Fact]
        public void Verify_Certificate_Chain()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);
            using var serverCert = CreateServerCert(intermediateCa);

            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.ExtraStore.Add(rootCa);

            var isValid = chain.Build(serverCert);
            Assert.True(isValid, $"Chain validation failed: {string.Join(", ", chain.ChainStatus.Select(s => s.Status))}");
        }

        [Fact]
        public void Create_Certificate_With_ECDSA()
        {
            using var rootCa = new CertificateRequestBuilder()
                .WithSubject("CN=ECDsa Root CA, O=Test Organization, C=US")
                .AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign)
                .WithECDsa(256)
                .BuildCertificate();

            Assert.NotNull(rootCa);
            Assert.True(rootCa.HasPrivateKey);

            using var serverCert = new CertificateRequestBuilder()
                .WithSubject("CN=ecdsa.example.com")
                .WithIssuer(rootCa)
                .WithDnsNames("ecdsa.example.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication)
                .WithECDsa(256)
                .BuildCertificate();

            Assert.NotNull(serverCert);
            Assert.True(serverCert.HasPrivateKey);
        }

        [Fact]
        public void Create_Certificate_With_Email_And_UPN()
        {
            using var rootCa = CreateRootCa();

            using var userCert = new CertificateRequestBuilder()
                .WithSubject("CN=Test User, E=test@example.com")
                .WithIssuer(rootCa)
                .WithEmails("test@example.com")
                .WithUserPrincipalNames("test@example.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ClientAuthentication, EnhancedKeyUsageOids.SecureEmail)
                .WithRsa(2048)
                .BuildCertificate();

            Assert.NotNull(userCert);

            var san = userCert.Extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
            Assert.NotNull(san);
        }

        [Fact]
        public void Create_Certificate_With_Custom_Serial()
        {
            using var rootCa = CreateRootCa();

            var serial = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
            using var cert = new CertificateRequestBuilder()
                .WithSubject("CN=Serial Test")
                .WithIssuer(rootCa)
                .WithSerialNumber(serial)
                .WithRsa(2048)
                .BuildCertificate();

            Assert.NotNull(cert);
            Assert.StartsWith("0102030405060708", cert.SerialNumber, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void Self_signed_certificate_honors_explicit_serial()
        {
            byte[] serial = [0x12, 0x34, 0x56];
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=serial")
                .WithSerialNumber(serial)
                .WithRsa(2048)
                .BuildCertificate();
            Assert.Equal(serial, certificate.SerialNumberBytes.ToArray());
        }

        [Fact]
        public void Self_signed_ecdsa_certificate_honors_explicit_serial()
        {
            byte[] serial = [0x12, 0x34, 0x56];
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=serial")
                .WithSerialNumber(serial)
                .WithECDsa(256)
                .BuildCertificate();
            Assert.Equal(serial, certificate.SerialNumberBytes.ToArray());
            Assert.True(certificate.HasPrivateKey);
        }

        [Fact]
        public void Self_signed_rsa_pss_certificate_honors_explicit_serial()
        {
            byte[] serial = [0x7f, 0x12];
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=serial")
                .WithSerialNumber(serial)
                .WithRsa(2048, RSASignaturePadding.Pss)
                .BuildCertificate();
            Assert.Equal(serial, certificate.SerialNumberBytes.ToArray());
            Assert.Equal("1.2.840.113549.1.1.10", certificate.SignatureAlgorithm.Value);
        }

        [Fact]
        public void Self_signed_certificates_without_serial_use_random_serials()
        {
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=random").WithRsa(2048);
            using var first = builder.BuildCertificate();
            using var second = builder.BuildCertificate();
            Assert.NotEqual(first.SerialNumber, second.SerialNumber);
        }

        [Theory]
        [InlineData(2)]
        [InlineData(3)]
        public void Issuer_rejects_equal_or_larger_subordinate_path_length(int subordinate)
        {
            using var issuer = new CertificateRequestBuilder()
                .WithSubject("CN=issuer")
                .AsCertificateAuthority()
                .WithPathLengthConstraint(2, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign)
                .WithRsa(2048)
                .BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder.WithSubject("CN=subordinate").WithIssuer(issuer).AsCertificateAuthority()
                .WithPathLengthConstraint(subordinate, critical: true).WithRsa(2048);
            Assert.Throws<InvalidOperationException>(builder.BuildCertificate);
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void Issuer_accepts_smaller_path_length_or_unconstrained_issuer(bool constrained)
        {
            using var root = new CertificateRequestBuilder();
            root.WithSubject("CN=issuer").AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign).WithRsa(2048);
            if (constrained)
                root.WithPathLengthConstraint(2, critical: true);
            using var issuer = root.BuildCertificate();
            using var subordinate = new CertificateRequestBuilder()
                .WithSubject("CN=subordinate").WithIssuer(issuer).AsCertificateAuthority()
                .WithPathLengthConstraint(constrained ? 1 : 3, critical: true).WithRsa(2048)
                .BuildCertificate();
            Assert.True(subordinate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        }

        [Theory]
        [InlineData(new byte[] { })]
        [InlineData(new byte[] { 0x80 })]
        [InlineData(new byte[] { 0x00 })]
        public void WithSerialNumber_Rejects_Non_Positive_Values(byte[] serial)
        {
            Assert.ThrowsAny<ArgumentException>(() => new CertificateRequestBuilder()
                .WithSerialNumber(serial));
        }

        [Fact]
        public void WithSerialNumber_Copies_Caller_Owned_Bytes()
        {
            var serial = new byte[] { 0x01, 0x02, 0x03, 0x04 };
            using var issuer = CreateRootCa();
            var builder = new CertificateRequestBuilder()
                .WithSubject("CN=copy.example.com")
                .WithIssuer(issuer)
                .WithSerialNumber(serial)
                .WithRsa(2048);
            serial[0] = 0x05;
            using var certificate = builder.BuildCertificate();

            Assert.StartsWith("01020304", certificate.SerialNumber, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void Create_Certificate_Uses_A_Random_Positive_Serial()
        {
            using var issuer = CreateRootCa();
            using var first = new CertificateRequestBuilder()
                .WithSubject("CN=first.example.com")
                .WithIssuer(issuer)
                .WithRsa(2048)
                .BuildCertificate();
            using var second = new CertificateRequestBuilder()
                .WithSubject("CN=second.example.com")
                .WithIssuer(issuer)
                .WithRsa(2048)
                .BuildCertificate();

            Assert.NotEqual(first.SerialNumber, second.SerialNumber);
            Assert.Equal(32, first.SerialNumber.Length);
            Assert.DoesNotContain('-', first.SerialNumber);
        }

        [Fact]
        public void BuildCertificate_Rejects_A_Non_Increasing_Validity_Range()
        {
            var now = DateTimeOffset.UtcNow;

            Assert.Throws<InvalidOperationException>(() => new CertificateRequestBuilder()
                .WithSubject("CN=invalid.example.com")
                .WithRsa(2048)
                .WithDateRange(now, now)
                .BuildCertificate());
        }

        [Fact]
        public void Builder_Dispose_Does_Not_Dispose_The_Returned_Certificate_Key()
        {
            var builder = new CertificateRequestBuilder()
                .WithSubject("CN=owned-key.example.com")
                .WithRsa(2048);
            using var certificate = builder.BuildCertificate();

            builder.Dispose();

            Assert.True(certificate.HasPrivateKey);
            using var key = certificate.GetRSAPrivateKey();
            Assert.NotNull(key);
        }

        [Fact]
        public void Builder_Reset_Clears_State()
        {
            var builder = new CertificateRequestBuilder()
                .WithSubject("CN=Test")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication)
                .AsCertificateAuthority();

            builder.Reset();

            builder.WithSubject("CN=Reset Test");
            using var cert = builder.BuildCertificate();

            var basicConstraints = cert.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.False(basicConstraints.CertificateAuthority);
        }

        [Fact]
        public void Builder_Reset_Clears_Path_Length_Constraint()
        {
            using var builder = new CertificateRequestBuilder()
                .WithSubject("CN=Old CA")
                .AsCertificateAuthority()
                .WithPathLengthConstraint(0, critical: true);

            builder.Reset();

            using var certificate = builder
                .WithSubject("CN=Reset Leaf")
                .WithRsa(2048)
                .BuildCertificate();

            var constraints = certificate.Extensions
                .OfType<X509BasicConstraintsExtension>()
                .Single();
            Assert.False(constraints.CertificateAuthority);
            Assert.False(constraints.HasPathLengthConstraint);
        }

        [Fact]
        public void Build_Throws_When_Subject_Not_Set()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<InvalidOperationException>(builder.Build);
        }

        [Fact]
        public void WithRsa_Throws_For_Invalid_KeySize()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithRsa(1024));
            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithRsa(1536));
        }

        [Fact]
        public void WithPathLengthConstraint_Throws_For_Negative_Value()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentOutOfRangeException>(
                () => builder.WithPathLengthConstraint(-1, critical: true));
        }

        [Fact]
        public void Build_Rejects_PathLengthConstraint_For_A_Non_CA()
        {
            using var builder = new CertificateRequestBuilder();
            builder
                .WithSubject("CN=not-a-ca")
                .WithPathLengthConstraint(0, critical: true)
                .WithRsa(2048);

            Assert.Throws<InvalidOperationException>(builder.Build);
        }

        [Fact]
        public void WithIssuer_Rejects_A_Non_CA_Certificate()
        {
            using var issuer = new CertificateRequestBuilder()
                .WithSubject("CN=not-a-ca")
                .WithRsa(2048)
                .BuildCertificate();
            using var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentException>(() => builder.WithIssuer(issuer));
        }

        [Fact]
        public void WithIssuer_Rejects_A_CA_Without_KeyCertSign_Usage()
        {
            using var issuer = new CertificateRequestBuilder()
                .WithSubject("CN=signing-not-allowed")
                .AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithRsa(2048)
                .BuildCertificate();
            using var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentException>(() => builder.WithIssuer(issuer));
        }

        [Fact]
        public void BuildCertificate_Rejects_Validity_Outside_Issuer_Validity()
        {
            var now = DateTimeOffset.UtcNow;
            using var issuer = new CertificateRequestBuilder()
                .WithSubject("CN=limited-issuer")
                .AsCertificateAuthority()
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign)
                .WithDateRange(now.AddDays(-1), now.AddDays(1))
                .WithRsa(2048)
                .BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder
                .WithSubject("CN=outside-validity")
                .WithIssuer(issuer)
                .WithDateRange(now, now.AddDays(2))
                .WithRsa(2048);

            Assert.Throws<InvalidOperationException>(builder.BuildCertificate);
        }

        [Fact]
        public void Reset_Removes_The_Previous_Issuer()
        {
            using var issuer = CreateRootCa();
            using var builder = new CertificateRequestBuilder();
            builder.WithIssuer(issuer);
            builder.Reset();

            using var certificate = builder
                .WithSubject("CN=self-signed-after-reset")
                .WithRsa(2048)
                .BuildCertificate();

            Assert.Equal(certificate.Subject, certificate.Issuer);
        }

        [Fact]
        public void BuildCertificate_Rejects_A_CA_Below_A_Zero_PathLength_Issuer()
        {
            using var issuer = new CertificateRequestBuilder()
                .WithSubject("CN=zero-path-length")
                .AsCertificateAuthority()
                .WithPathLengthConstraint(0, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign)
                .WithRsa(2048)
                .BuildCertificate();
            using var builder = new CertificateRequestBuilder();
            builder
                .WithSubject("CN=forbidden-intermediate")
                .WithIssuer(issuer)
                .AsCertificateAuthority()
                .WithRsa(2048);

            Assert.Throws<InvalidOperationException>(builder.BuildCertificate);
        }

        [Fact]
        public void WithSigningAlgorithm_Rejects_Weak_Or_Unknown_Hashes()
        {
            using var builder = new CertificateRequestBuilder();

            Assert.Throws<NotSupportedException>(
                () => builder.WithSigningAlgorithm(HashAlgorithmName.SHA1));
            Assert.Throws<NotSupportedException>(
                () => builder.WithSigningAlgorithm(new HashAlgorithmName("unknown")));
        }

        [Fact]
        public void WithECDsa_Throws_For_Invalid_KeySize()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithECDsa(128));
        }

        [Fact]
        public void WithSerialNumber_Throws_For_Negative_Value()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithSerialNumber(-1));
            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithSerialNumber((int)-1));
        }

        [Fact]
        public void WithSerialNumber_Encodes_Numeric_Value_As_Big_Endian()
        {
            using var issuer = CreateRootCa();
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=Numeric Serial")
                .WithIssuer(issuer)
                .WithSerialNumber(0x01020304)
                .WithRsa(2048)
                .BuildCertificate();

            Assert.StartsWith("01020304", certificate.SerialNumber, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void WithSerialNumber_Rejects_Unsigned_Zero_And_Negative_Der_Values()
        {
            var builder = new CertificateRequestBuilder();

            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithSerialNumber((uint)0));
            Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithSerialNumber((ulong)0));
            Assert.Throws<ArgumentOutOfRangeException>(
                () => builder.WithSerialNumber(ulong.MaxValue));
        }

        [Fact]
        public void BasicConstraints_Is_Critical_For_CA_Certificate()
        {
            using var ca = new CertificateRequestBuilder()
                .WithSubject("CN=Test CA")
                .AsCertificateAuthority(critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign, critical: true)
                .WithRsa(2048)
                .BuildCertificate();

            var basicConstraints = ca.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.True(basicConstraints.Critical);
        }

        [Fact]
        public void KeyUsage_Can_Be_Set_Critical()
        {
            using var cert = new CertificateRequestBuilder()
                .WithSubject("CN=Test Cert")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature, critical: true)
                .WithRsa(2048)
                .BuildCertificate();

            var keyUsage = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(keyUsage);
            Assert.True(keyUsage.Critical);
        }

        [Fact]
        public void EnhancedKeyUsage_Can_Be_Set_Critical()
        {
            using var cert = new CertificateRequestBuilder()
                .WithSubject("CN=Test Server")
                .WithEnhancedKeyUsages(critical: true, EnhancedKeyUsageOids.ServerAuthentication)
                .WithRsa(2048)
                .BuildCertificate();

            var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(eku);
            Assert.True(eku.Critical);
        }

        [Fact]
        public void Non_CA_Certificate_Has_Non_Critical_BasicConstraints_By_Default()
        {
            using var cert = new CertificateRequestBuilder()
                .WithSubject("CN=Test End Entity")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature)
                .WithRsa(2048)
                .BuildCertificate();

            var basicConstraints = cert.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.False(basicConstraints.Critical);
            Assert.False(basicConstraints.CertificateAuthority);
        }

        [Fact]
        public void Create_Private_Pki_With_Root_Intermediate_Server_And_Client_Certificates()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);
            using var serverCert = CreateServerCert(intermediateCa);
            using var clientCert = new CertificateRequestBuilder()
                .WithSubject("CN=client.example.com, O=Test Organization, C=US")
                .WithIssuer(intermediateCa)
                .WithEmails("client@example.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true)
                .WithEnhancedKeyUsages(critical: true, EnhancedKeyUsageOids.ClientAuthentication)
                .WithRsa(2048)
                .WithDateRange(DateTimeOffset.UtcNow.AddSeconds(1), DateTimeOffset.UtcNow.AddYears(1))
                .BuildCertificate();

            AssertValidChain(serverCert, intermediateCa, rootCa);
            AssertValidChain(clientCert, intermediateCa, rootCa);
            AssertCaBasicConstraintsAreCritical(rootCa, pathLengthConstraint: 1);
            AssertCaBasicConstraintsAreCritical(intermediateCa, pathLengthConstraint: 0);
            AssertHasEnhancedKeyUsage(serverCert, Oids.ServerAuthentication);
            AssertHasEnhancedKeyUsage(clientCert, Oids.ClientAuthentication);
        }

        [Fact]
        public void Create_Code_Signing_Certificate_With_Policy_And_Authority_Info_Access()
        {
            using var rootCa = CreateRootCa();
            using var intermediateCa = CreateIntermediateCa(rootCa);
            using var codeSigningCert = new CertificateRequestBuilder()
                .WithSubject("CN=Neotales Code Signing, O=Test Organization, C=US")
                .WithIssuer(intermediateCa)
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature, critical: true)
                .WithEnhancedKeyUsages(critical: true, EnhancedKeyUsageOids.CodeSigning)
                .WithCertificatePolicies(new Oid("1.3.6.1.4.1.55555.1.1"))
                .WithOcspUrls(new Uri("http://pki.example.com/ocsp"))
                .WithCaIssuerUrls(new Uri("http://pki.example.com/intermediate.cer"))
                .WithRsa(3072)
                .BuildCertificate();

            AssertValidChain(codeSigningCert, intermediateCa, rootCa);
            AssertHasEnhancedKeyUsage(codeSigningCert, Oids.CodeSigning);
            Assert.Contains(codeSigningCert.Extensions, static extension => extension.Oid?.Value == "2.5.29.32");
            Assert.Contains(codeSigningCert.Extensions, static extension => extension.Oid?.Value == "1.3.6.1.5.5.7.1.1");
        }

        [Theory]
        [InlineData("2.999.3")]
        [InlineData("2.999999.1")]
        [InlineData("1.3.6.1.4.1.55555.1.1")]
        public void Certificate_Policy_Oid_Uses_Der_Base128_Encoding(string policyOid)
        {
            using var certificate = new CertificateRequestBuilder()
                .WithSubject("CN=Policy OID Test")
                .WithCertificatePolicies(new Oid(policyOid))
                .WithRsa(2048)
                .BuildCertificate();
            var extension = certificate.Extensions["2.5.29.32"];
            Assert.NotNull(extension);

            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var policies = reader.ReadSequence();
            var policy = policies.ReadSequence();

            Assert.Equal(policyOid, policy.ReadObjectIdentifier());
            policy.ThrowIfNotEmpty();
            policies.ThrowIfNotEmpty();
            reader.ThrowIfNotEmpty();
        }

        [Theory]
        [InlineData("1.40.3")]
        [InlineData("3.1.3")]
        [InlineData("1..3")]
        public void WithCertificatePolicies_Rejects_Malformed_Oids(string policyOid)
        {
            Assert.Throws<ArgumentException>(() => new CertificateRequestBuilder()
                .WithCertificatePolicies(new Oid(policyOid)));
        }

        [Fact]
        public void BuildCertificate_Does_Not_Add_Empty_San_Or_Eku_Extensions()
        {
            using var cert = new CertificateRequestBuilder()
                .WithSubject("CN=No Optional Extensions")
                .WithRsa(2048)
                .BuildCertificate();

            Assert.DoesNotContain(cert.Extensions, static extension => extension.Oid?.Value == "2.5.29.17");
            Assert.DoesNotContain(cert.Extensions, static extension => extension.Oid?.Value == "2.5.29.37");
        }

        private static X509Certificate2 CreateRootCa()
        {
            return new CertificateRequestBuilder()
                .WithSubject("CN=Test Root CA, O=Test Organization, C=US")
                .AsCertificateAuthority(critical: true)
                .WithPathLengthConstraint(1, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true)
                .WithRsa(4096)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(20))
                .BuildCertificate();
        }

        private static X509Certificate2 CreateIntermediateCa(X509Certificate2 rootCa)
        {
            return new CertificateRequestBuilder()
                .WithSubject("CN=Test Intermediate CA, O=Test Organization, C=US")
                .WithIssuer(rootCa)
                .AsCertificateAuthority(critical: true)
                .WithPathLengthConstraint(0, critical: true)
                .WithKeyUsage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, critical: true)
                .WithRsa(4096)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(10))
                .BuildCertificate();
        }

        private static X509Certificate2 CreateServerCert(X509Certificate2 issuer)
        {
            return new CertificateRequestBuilder()
                .WithSubject("CN=test.example.com, O=Test Organization, C=US")
                .WithIssuer(issuer)
                .WithDnsNames("test.example.com", "www.example.com")
                .WithKeyUsage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)
                .WithEnhancedKeyUsages(EnhancedKeyUsageOids.ServerAuthentication)
                .WithRsa(2048)
                .WithDateRange(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(2))
                .BuildCertificate();
        }

        private static void AssertValidChain(X509Certificate2 certificate, X509Certificate2 intermediateCa, X509Certificate2 rootCa)
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            chain.ChainPolicy.VerificationTime = certificate.NotBefore.AddSeconds(1);
            chain.ChainPolicy.ExtraStore.Add(intermediateCa);
            chain.ChainPolicy.ExtraStore.Add(rootCa);

            Assert.True(chain.Build(certificate), string.Join(", ", chain.ChainStatus.Select(static status => status.StatusInformation)));
        }

        private static void AssertHasEnhancedKeyUsage(X509Certificate2 certificate, string oid)
        {
            var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
            Assert.NotNull(eku);
            Assert.Contains(eku.EnhancedKeyUsages.OfType<Oid>(), item => item.Value == oid);
        }

        private static void AssertCaBasicConstraintsAreCritical(X509Certificate2 certificate, int pathLengthConstraint)
        {
            var basicConstraints = certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            Assert.NotNull(basicConstraints);
            Assert.True(basicConstraints.Critical);
            Assert.True(basicConstraints.CertificateAuthority);
            Assert.True(basicConstraints.HasPathLengthConstraint);
            Assert.Equal(pathLengthConstraint, basicConstraints.PathLengthConstraint);
        }
    }

}
