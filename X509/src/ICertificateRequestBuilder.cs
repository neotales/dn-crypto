using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Neotales.Crypto.X509
{
    /// <summary>
    /// A builder for a certificate request: every <c>With</c> member adds one
    /// piece of subject, extension or key information, and the two build members
    /// turn the accumulated state into a request or a certificate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Each <c>With</c> member returns the same interface so a certificate is
    /// described in one expression. <c>null</c> where a collection is expected
    /// means "no entries", not "leave the existing entries", so a second call
    /// replaces rather than appends.
    /// </para>
    /// <para>
    /// A builder owns a key, so it is disposable and disposing it disposes the
    /// key. Nothing is validated until a build member runs, which is what lets a
    /// caller describe a certificate in any order.
    /// </para>
    /// </remarks>
    public interface ICertificateRequestBuilder : IDisposable
    {
        /// <summary>
        /// Marks the certificate as a certificate authority, or clears the mark.
        /// </summary>
        /// <param name="isCertificateAuthority">
        /// <see langword="true"/> to set the basic constraints extension to CA,
        /// <see langword="false"/> to clear it.
        /// </param>
        /// <param name="critical">
        /// Whether the basic constraints extension is marked critical. A CA
        /// certificate that allows anything but a leaf should be critical.
        /// </param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder AsCertificateAuthority(bool isCertificateAuthority = true, bool critical = true);

        /// <summary>
        /// Builds the platform <see cref="CertificateRequest"/> from the state
        /// accumulated so far.
        /// </summary>
        /// <returns>
        /// A request the caller can inspect or sign. The builder keeps its key, so
        /// the request is signed by <see cref="BuildCertificate"/> rather than
        /// from here.
        /// </returns>
        /// <exception cref="CryptographicException">
        /// No key has been set, or the accumulated state is not a valid request.
        /// </exception>
        CertificateRequest Build();

        /// <summary>
        /// Builds and signs a certificate from the state accumulated so far.
        /// </summary>
        /// <returns>
        /// A signed certificate the caller disposes. A self signed or chained
        /// certificate depending on whether <see cref="WithIssuer(X509Certificate2)"/> was called.
        /// </returns>
        /// <remarks>
        /// RSA, ECDSA, and ML-DSA signers attach their subject private key where
        /// supported. Ed25519 and custom signers return public-only certificates.
        /// The caller owns and must dispose the returned certificate. Disposing the
        /// builder releases generated keys, not caller-supplied signers.
        /// </remarks>
        /// <exception cref="CryptographicException">
        /// No key has been set, the accumulated state is not a valid request, or
        /// the signature could not be produced.
        /// </exception>
        X509Certificate2 BuildCertificate();

        /// <summary>
        /// Discards the accumulated subject, extensions and key, leaving an
        /// empty builder.
        /// </summary>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder Reset();

        /// <summary>
        /// Sets the subject alternative name DNS entries.
        /// </summary>
        /// <param name="dnsNames">The DNS names, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithDnsNames(params string[]? dnsNames);

        /// <summary>
        /// Sets the subject alternative name email entries.
        /// </summary>
        /// <param name="emails">The email addresses, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEmails(params string[]? emails);

        /// <summary>
        /// Sets the subject alternative name IP address entries.
        /// </summary>
        /// <param name="ipAddresses">The addresses, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithIpAddresses(params IPAddress[]? ipAddresses);

        /// <summary>
        /// Sets the subject alternative name user principal name entries.
        /// </summary>
        /// <param name="userPrincipalNames">
        /// The principal names, or <see langword="null"/> for none.
        /// </param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithUserPrincipalNames(params string[]? userPrincipalNames);

        /// <summary>
        /// Sets an RSA key of the given size, replacing any key already set.
        /// </summary>
        /// <param name="keySize">The modulus size in bits, 2048 or more.</param>
        /// <param name="padding">
        /// The signature padding, or <see langword="null"/> for PKCS#1 v1.5.
        /// </param>
        /// <param name="force">
        /// Whether to accept a key size the platform would refuse. It exists for
        /// a test that needs a small key; do not use it for a certificate anyone
        /// will rely on.
        /// </param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithRsa(int keySize, RSASignaturePadding? padding = null, bool force = false);

        /// <summary>
        /// Sets an ECDSA key on the given curve, replacing any key already set.
        /// </summary>
        /// <param name="keySize">The curve size in bits, 256 or 384.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithECDsa(int keySize);

        /// <summary>Uses a caller-owned subject signer; the builder never disposes it.</summary>
        /// <param name="signer">The subject signer.</param>
        /// <returns>This builder.</returns>
        /// <remarks>Custom signers with algorithm parameters are unsupported; use <see cref="RsaCertificateSigner"/> for RSA-PSS. Custom and Ed25519 subject certificates are public-only.</remarks>
        ICertificateRequestBuilder WithSigner(ICertificateSigner signer);

        /// <summary>Uses a copied Ed25519 seed for the subject key.</summary>
        /// <param name="privateKey">The caller-owned private seed.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEd25519(ReadOnlySpan<byte> privateKey);

        /// <summary>Generates a builder-owned ML-DSA subject key.</summary>
        /// <param name="algorithm">The ML-DSA variant.</param>
        /// <returns>This builder.</returns>
        /// <exception cref="PlatformNotSupportedException">ML-DSA is unavailable on the platform.</exception>
#pragma warning disable SYSLIB5006 // .NET exposes ML-DSA as an experimental API.
        ICertificateRequestBuilder WithMLDsa(MLDsaAlgorithm algorithm);
#pragma warning restore SYSLIB5006

        /// <summary>
        /// Sets the extended key usage extension from raw object identifiers.
        /// </summary>
        /// <param name="enhancedKeyUsages">The usages, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEnhancedKeyUsages(params Oid[] enhancedKeyUsages);

        /// <summary>
        /// Sets the extended key usage extension from the named usages.
        /// </summary>
        /// <param name="enhancedKeyUsages">The usages, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEnhancedKeyUsages(params EnhancedKeyUsageOids[] enhancedKeyUsages);

        /// <summary>
        /// Sets the extended key usage extension and says whether it is critical.
        /// </summary>
        /// <param name="critical">Whether the extension is marked critical.</param>
        /// <param name="enhancedKeyUsages">The usages, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEnhancedKeyUsages(bool critical, params EnhancedKeyUsageOids[] enhancedKeyUsages);

        /// <summary>
        /// Sets the key usage extension.
        /// </summary>
        /// <param name="flags">The permitted key usages.</param>
        /// <param name="critical">Whether the extension is marked critical.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithKeyUsage(X509KeyUsageFlags flags, bool critical = false);

        /// <summary>
        /// Sets the hash the request is signed with.
        /// </summary>
        /// <param name="name">The hash algorithm name.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithSigningAlgorithm(HashAlgorithmName name);

        /// <summary>
        /// Adds raw extensions, replacing any extension previously added.
        /// </summary>
        /// <param name="extensions">The extensions, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithExtensions(params X509Extension[] extensions);

        /// <summary>
        /// Sets the certificate policies extension.
        /// </summary>
        /// <param name="policies">The policy object identifiers, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithCertificatePolicies(params Oid[] policies);

        /// <summary>
        /// Sets the basic constraints path length, which bounds how far down a
        /// chain this certificate may sign.
        /// </summary>
        /// <param name="pathLengthConstraint">The number of intermediate certificates allowed below this one.</param>
        /// <param name="critical">Whether the basic constraints extension is marked critical.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithPathLengthConstraint(int pathLengthConstraint, bool critical);

        /// <summary>
        /// Signs the certificate with an existing issuer rather than with the
        /// builder's own key, which is what produces a chain.
        /// </summary>
        /// <param name="issuer">
        /// The issuing certificate. It must carry a private key, or this method
        /// rejects it. The caller retains ownership and must keep it usable until
        /// <see cref="BuildCertificate"/> completes.
        /// </param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithIssuer(X509Certificate2 issuer);

        /// <summary>Uses a caller-owned issuer certificate and matching signer.</summary>
        /// <param name="issuer">The issuer certificate.</param>
        /// <param name="issuerSigner">The caller-owned matching signer.</param>
        /// <returns>This builder.</returns>
        /// <remarks>Parameterized custom signers are unsupported; use <see cref="RsaCertificateSigner"/> for RSA-PSS.</remarks>
        ICertificateRequestBuilder WithIssuer(X509Certificate2 issuer, ICertificateSigner issuerSigner);

        /// <summary>
        /// Sets the authority information access OCSP responder locations.
        /// </summary>
        /// <param name="urls">The responder URLs.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithOcspUrls(params Uri[] urls);

        /// <summary>
        /// Sets the certificate policies issuer alternative name locations.
        /// </summary>
        /// <param name="urls">The issuer URLs.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithCaIssuerUrls(params Uri[] urls);

        /// <summary>
        /// Sets the subject distinguished name.
        /// </summary>
        /// <param name="subject">The subject, in the platform's <c>X500DistinguishedName</c> syntax.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithSubject(string subject);

        /// <summary>
        /// Sets the start of the validity period.
        /// </summary>
        /// <param name="startAt">The first instant the certificate is valid at.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithStartDate(DateTimeOffset startAt);

        /// <summary>
        /// Sets the end of the validity period.
        /// </summary>
        /// <param name="endAt">The first instant the certificate is no longer valid at.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithEndDate(DateTimeOffset endAt);

        /// <summary>
        /// Sets both ends of the validity period at once.
        /// </summary>
        /// <param name="startAt">The first instant the certificate is valid at.</param>
        /// <param name="endAt">The first instant the certificate is no longer valid at.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithDateRange(DateTimeOffset startAt, DateTimeOffset endAt);

        /// <summary>
        /// Sets the serial number from its big endian encoding.
        /// </summary>
        /// <param name="serialNumber">The serial number bytes, most significant first.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithSerialNumber(byte[] serialNumber);

        /// <summary>
        /// Sets the serial number from a 32-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithSerialNumber(int serialNumber);

        /// <summary>
        /// Sets the serial number from a 64-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithSerialNumber(long serialNumber);

        /// <summary>
        /// Sets the uniform resource identifier subject alternative names.
        /// </summary>
        /// <param name="uris">The URIs, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        ICertificateRequestBuilder WithUrls(params Uri[]? uris);
    }
}
