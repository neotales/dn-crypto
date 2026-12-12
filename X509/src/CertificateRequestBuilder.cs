using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

// .NET 11 exposes ML-DSA certificate APIs as experimental.
#pragma warning disable SYSLIB5006
// ReSharper disable ParameterHidesMember
namespace Neotales.Crypto.X509
{

    /// <summary>
    /// Builds certificate requests with explicit extensions.
    /// </summary>
    /// <remarks>
    /// Prefer this builder over ad-hoc <see cref="CertificateRequest"/> mutation so
    /// critical flags and path-length constraints stay consistent.
    /// </remarks>
    public class CertificateRequestBuilder : ICertificateRequestBuilder
    {
        private readonly List<Oid> enhancedKeyUsage = [];

        private readonly List<X509Extension> extensions = [];

        private readonly List<(string methodOid, Uri location)> authorityInformationAccess = [];

        private SubjectAlternativeNameBuilder sanBuilder = new();

        private ECDsa? ecdsa;

        private ICertificateSigner? subjectSigner;
        private ICertificateSigner? ownedSigner;
        private ICertificateSigner? issuerSigner;
        private MLDsa? ownedMlDsa;

        private bool hasPathConstraint;

        private bool isCa;

        private bool isBasicConstraintsCritical;

        private bool isEnhancedKeyUsageCritical;

        private bool isKeyUsageCritical;

        private bool isPathConstraintCritical;

        private X509KeyUsageFlags keyUsage;

        private DateTimeOffset? notAfter;

        private DateTimeOffset? notBefore;

        private int pathLengthConstraint;

        private CertificateRequest? request;

        private RSA? rsa;

        private RSASignaturePadding rsaSignaturePadding = RSASignaturePadding.Pkcs1;

        private byte[]? serialNumber;

        private X509Certificate2? signer;

        private HashAlgorithmName signingAlgo = HashAlgorithmName.SHA256;

        private string? subject;

        /// <summary>
        /// Marks the certificate as a certificate authority, or clears the mark.
        /// </summary>
        /// <param name="isCertificateAuthority">
        /// <see langword="true"/> to set the basic constraints extension to CA,
        /// <see langword="false"/> to clear it.
        /// </param>
        /// <param name="critical">
        /// Whether the basic constraints extension is marked critical. A CA certificate
        /// that allows anything but a leaf should be critical.
        /// </param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder AsCertificateAuthority(bool isCertificateAuthority = true, bool critical = true)
        {
            this.isCa = isCertificateAuthority;
            this.isBasicConstraintsCritical = critical;
            return this;
        }

        /// <summary>
        /// Disposes key material owned by this builder.
        /// </summary>
        public void Dispose()
        {
            this.ReleaseOwnedKeys();
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Finalizes an instance of the <see cref="CertificateRequestBuilder"/> class.
        /// Disposes owned keys if the builder was abandoned.
        /// </summary>
        ~CertificateRequestBuilder()
        {
            this.ReleaseOwnedKeys();
        }

        /// <summary>
        /// Builds the platform <see cref="CertificateRequest"/> from the state
        /// accumulated so far.
        /// </summary>
        /// <returns>
        /// A request the caller can inspect or sign. The builder keeps its key, so the
        /// request is signed by <see cref="BuildCertificate"/> rather than from here.
        /// </returns>
        /// <exception cref="CryptographicException">
        /// No key has been set, or the accumulated state is not a valid request.
        /// </exception>
        public CertificateRequest Build()
        {
            if (this.subject.IsNullOrWhiteSpace())
            {
                throw new InvalidOperationException("The subject for the certificate request must not be null.");
            }

            if (this.hasPathConstraint && !this.isCa)
            {
                throw new InvalidOperationException(
                    "A path length constraint requires a certificate authority.");
            }

            if (this.subjectSigner is not null)
            {
                this.request = this.subjectSigner is RsaCertificateSigner rsaSigner
                    ? new CertificateRequest(new X500DistinguishedName(this.subject), this.subjectSigner.PublicKey, this.signingAlgo, rsaSigner.Padding)
                    : new CertificateRequest(new X500DistinguishedName(this.subject), this.subjectSigner.PublicKey, this.signingAlgo);
            }
            else if (this.ecdsa is not null)
            {
                this.request = new CertificateRequest(this.subject, this.ecdsa, this.signingAlgo);
            }
            else
            {
                this.rsa ??= RSA.Create(2048);
                this.request = new CertificateRequest(this.subject, this.rsa, this.signingAlgo, this.rsaSignaturePadding);
            }

            CertificateRequest? req = this.request;
            req.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    this.isCa,
                    this.hasPathConstraint,
                    this.pathLengthConstraint,
                    this.isBasicConstraintsCritical || this.isPathConstraintCritical));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(this.keyUsage, this.isKeyUsageCritical));

            if (this.signer != null)
            {
                // set the AuthorityKeyIdentifier. There is no built-in
                // support, so it needs to be copied from the Subject Key
                // Identifier of the signing certificate and massaged slightly.
                // AuthorityKeyIdentifier is "KeyID=<subject key identifier>"
                foreach (X509Extension? item in this.signer.Extensions)
                {
                    // "Subject Key Identifier"
                    if (item.Oid?.Value == "2.5.29.14")
                    {
                        byte[] issuerSubjectKey = item.RawData;

                        // var issuerSubjectKey = signingCertificate.Extensions["Subject Key Identifier"].RawData;
                        ArraySegment<byte> segment = new(issuerSubjectKey, 2, issuerSubjectKey.Length - 2);
                        byte[] authorityKeyIdentifier = new byte[segment.Count + 4];

                        // "KeyID" bytes
                        authorityKeyIdentifier[0] = 0x30;
                        authorityKeyIdentifier[1] = 0x16;
                        authorityKeyIdentifier[2] = 0x80;
                        authorityKeyIdentifier[3] = 0x14;

#if NETLEGACY
                        var j = 4;
                        foreach (var bit in segment)
                        {
                            authorityKeyIdentifier[j] = bit;
                            j++;
                        }
#else
                        segment.CopyTo(authorityKeyIdentifier, 4);
#endif

                        this.request.CertificateExtensions.Add(
                            new X509Extension("2.5.29.35", authorityKeyIdentifier, false));
                        break;
                    }
                }
            }

            var subjectAlternativeName = this.sanBuilder.Build();
            if (subjectAlternativeName.RawData.Length > 2)
            {
                req.CertificateExtensions.Add(subjectAlternativeName);
            }

            OidCollection oidCollection = [];

            foreach (Oid? id in this.enhancedKeyUsage)
            {
                oidCollection.Add(id);
            }

            if (oidCollection.Count > 0)
            {
                req.CertificateExtensions.Add(
                    new X509EnhancedKeyUsageExtension(oidCollection, this.isEnhancedKeyUsageCritical));
            }

            req.CertificateExtensions.Add(
                new X509SubjectKeyIdentifierExtension(req.PublicKey, false));

            foreach (var extension in this.extensions)
            {
                req.CertificateExtensions.Add(extension);
            }

            if (this.authorityInformationAccess.Count > 0)
            {
                req.CertificateExtensions.Add(BuildAuthorityInformationAccess(this.authorityInformationAccess));
            }

            return req;
        }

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
        /// builder releases its generated keys, not caller-supplied signers.
        /// </remarks>
        /// <exception cref="CryptographicException">
        /// No key has been set, the accumulated state is not a valid request, or the
        /// signature could not be produced.
        /// </exception>
        public X509Certificate2 BuildCertificate()
        {
            // Rebuild from the current builder state every time. A cached request
            // would let a policy changed after Build() travel into the signature.
            this.request = this.Build();
            DateTimeOffset nb = (this.notBefore ?? DateTime.UtcNow).ToUniversalTime();
            DateTimeOffset na;
            if (this.notAfter is not null)
            {
                na = this.notAfter.Value.ToUniversalTime();
            }
            else if (this.signer is not null)
            {
                na = new DateTimeOffset(this.signer.NotAfter.ToUniversalTime());
            }
            else
            {
                na = DateTimeOffset.UtcNow.AddYears(5);
            }

            if (na <= nb)
            {
                throw new InvalidOperationException(
                    "The certificate end date must be later than the start date.");
            }

            if (this.signer is not null)
            {
                var issuerNotBefore = new DateTimeOffset(this.signer.NotBefore.ToUniversalTime());
                var issuerNotAfter = new DateTimeOffset(this.signer.NotAfter.ToUniversalTime());
                if (nb < issuerNotBefore || na > issuerNotAfter)
                {
                    throw new InvalidOperationException(
                        "The certificate validity period must be within the issuer validity period.");
                }

                var issuerConstraints = this.signer.Extensions
                    .OfType<X509BasicConstraintsExtension>()
                    .FirstOrDefault();
                if (this.isCa && issuerConstraints?.HasPathLengthConstraint == true &&
                    (issuerConstraints.PathLengthConstraint == 0 ||
                     (this.hasPathConstraint && this.pathLengthConstraint >= issuerConstraints.PathLengthConstraint)))
                {
                    throw new InvalidOperationException(
                        "The issuer path length constraint does not permit the requested certificate authority.");
                }
            }

            if (this.signer is null)
            {
                if (this.subjectSigner is not null)
                {
                    var subjectGenerator = ResolveGenerator(this.subjectSigner);
                    using var result = this.request.Create(this.request.SubjectName, subjectGenerator, nb, na, this.serialNumber ?? CreateSerialNumber());
                    return AttachSubjectKey(result, this.subjectSigner);
                }

                if (this.serialNumber is null)
                    return this.request.CreateSelfSigned(nb, na);

                var generator = this.rsa is not null
                    ? X509SignatureGenerator.CreateForRSA(this.rsa, this.rsaSignaturePadding)
                    : X509SignatureGenerator.CreateForECDsa(this.ecdsa!);
                using var selfSigned = this.request.Create(this.request.SubjectName, generator, nb, na, this.serialNumber);
                if (this.rsa is not null)
                    return selfSigned.CopyWithPrivateKey(this.rsa);
                return selfSigned.CopyWithPrivateKey(this.ecdsa!);
            }

            byte[] serial;
            if (this.serialNumber is not null && this.serialNumber.Length > 0)
            {
                serial = this.serialNumber;
            }
            else
            {
                serial = CreateSerialNumber();
            }

            if (this.issuerSigner is not null)
            {
                if (!this.issuerSigner.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(this.signer.PublicKey.ExportSubjectPublicKeyInfo()))
                    throw new ArgumentException("The issuer signer public key does not match the issuer certificate.");
                using var result = this.request.Create(this.signer.SubjectName, ResolveGenerator(this.issuerSigner), nb, na, serial);
                if (this.subjectSigner is not null)
                    return AttachSubjectKey(result, this.subjectSigner);
                if (this.rsa is not null)
                    return result.CopyWithPrivateKey(this.rsa);
                if (this.ecdsa is not null)
                    return result.CopyWithPrivateKey(this.ecdsa);
                throw new InvalidOperationException("The certificate request has no private key.");
            }

            using var cert = this.CreateLegacyIssuedCertificate(nb, na, serial);

            // CertificateRequest.Create does not include the private key,
            // so we need to copy it to the generated certificate
            if (this.subjectSigner is not null)
                return AttachSubjectKey(cert, this.subjectSigner);
            if (this.rsa is not null)
            {
                return cert.CopyWithPrivateKey(this.rsa);
            }

            if (this.ecdsa is not null)
            {
                return cert.CopyWithPrivateKey(this.ecdsa);
            }

            throw new InvalidOperationException("The certificate request has no private key.");
        }

        /// <summary>
        /// Discards the accumulated subject, extensions and key, leaving an empty
        /// builder.
        /// </summary>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder Reset()
        {
            this.enhancedKeyUsage.Clear();
            this.extensions.Clear();
            this.authorityInformationAccess.Clear();
            this.sanBuilder = new SubjectAlternativeNameBuilder();
            this.ReleaseOwnedKeys();
            this.isCa = false;
            this.isBasicConstraintsCritical = false;
            this.isEnhancedKeyUsageCritical = false;
            this.isKeyUsageCritical = false;
            this.isPathConstraintCritical = false;
            this.keyUsage = X509KeyUsageFlags.None;
            this.hasPathConstraint = false;
            this.notAfter = null;
            this.notBefore = null;
            this.pathLengthConstraint = 0;
            this.request = null;
            this.rsaSignaturePadding = RSASignaturePadding.Pkcs1;
            this.serialNumber = null;
            this.signer = null;
            this.issuerSigner = null;
            this.signingAlgo = HashAlgorithmName.SHA256;
            this.subject = null;
            return this;
        }

        /// <summary>
        /// Sets the subject alternative name DNS entries.
        /// </summary>
        /// <param name="dnsNames">The DNS names, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithDnsNames(params string[]? dnsNames)
        {
            if (!(dnsNames?.Length > 0))
            {
                return this;
            }

            foreach (string dnsName in dnsNames)
            {
                this.sanBuilder.AddDnsName(dnsName);
            }

            return this;
        }

        /// <summary>
        /// Sets the subject alternative name email entries.
        /// </summary>
        /// <param name="emails">The email addresses, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithEmails(params string[]? emails)
        {
            if (!(emails?.Length > 0))
            {
                return this;
            }

            foreach (string email in emails)
            {
                this.sanBuilder.AddEmailAddress(email);
            }

            return this;
        }

        /// <summary>
        /// Sets the subject alternative name IP address entries.
        /// </summary>
        /// <param name="ipAddresses">The addresses, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithIpAddresses(params IPAddress[]? ipAddresses)
        {
            if (!(ipAddresses?.Length > 0))
            {
                return this;
            }

            foreach (IPAddress ipAddress in ipAddresses)
            {
                this.sanBuilder.AddIpAddress(ipAddress);
            }

            return this;
        }

        /// <summary>
        /// Sets the subject alternative name user principal name entries.
        /// </summary>
        /// <param name="userPrincipalNames">The principal names, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithUserPrincipalNames(params string[]? userPrincipalNames)
        {
            if (userPrincipalNames?.Length > 0)
            {
                foreach (string upn in userPrincipalNames)
                {
                    this.sanBuilder.AddUserPrincipalName(upn);
                }
            }

            return this;
        }

        /// <summary>
        /// Sets an RSA key of the given size, replacing any key already set.
        /// </summary>
        /// <param name="keySize">The modulus size in bits, 2048 or more.</param>
        /// <param name="padding">The signature padding, or <see langword="null"/> for PKCS#1 v1.5.</param>
        /// <param name="force">
        /// Whether to accept a key size the platform would refuse. It exists for a test
        /// that needs a small key; do not use it for a certificate anyone will rely on.
        /// </param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithRsa(int keySize, RSASignaturePadding? padding = null, bool force = false)
        {
            if (!force && (keySize < 2048 || keySize % 1024 != 0))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(keySize),
                    keySize,
                    "keySize must be a multiple of 1024 and have a value of 2048 or greater");
            }

            this.ReleaseOwnedKeys();
            this.rsa = RSA.Create(keySize);
            this.rsaSignaturePadding = padding ?? RSASignaturePadding.Pkcs1;
            this.ownedSigner = new RsaCertificateSigner(this.rsa, this.rsaSignaturePadding, this.signingAlgo);
            this.subjectSigner = this.ownedSigner;
            return this;
        }

        /// <summary>
        /// Sets an ECDSA key on the given curve, replacing any key already set.
        /// </summary>
        /// <param name="keySize">The curve size in bits, 256 or 384.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithECDsa(int keySize)
        {
            var allowedSizes = new[]
            {
                256, 384, 521,
            };

            if (Array.IndexOf(allowedSizes, keySize) == -1)
            {
                throw new ArgumentOutOfRangeException(nameof(keySize), keySize, "keySize must be 256, 384, or 521");
            }

            this.ReleaseOwnedKeys();
            this.ecdsa = ECDsa.Create();
            if (this.ecdsa is null)
            {
                throw new PlatformNotSupportedException(
                    "ECDsa is not supported for this version of .NET");
            }

            this.ecdsa.KeySize = keySize;
            this.ownedSigner = new ECDsaCertificateSigner(this.ecdsa, this.signingAlgo);
            this.subjectSigner = this.ownedSigner;

            return this;
        }

        /// <summary>Sets a caller-owned subject signer; the builder does not dispose it.</summary>
        /// <param name="signer">The subject signer.</param>
        /// <returns>This builder.</returns>
        /// <remarks>Custom signers with encoded algorithm parameters are unsupported; use <see cref="RsaCertificateSigner"/> for RSA-PSS. Custom and Ed25519 subject certificates are public-only.</remarks>
        public ICertificateRequestBuilder WithSigner(ICertificateSigner signer)
        {
            ArgumentNullException.ThrowIfNull(signer);
            this.ReleaseOwnedKeys();
            this.subjectSigner = signer;
            return this;
        }

        /// <summary>Sets an Ed25519 subject from a copied seed.</summary>
        /// <param name="privateKey">The caller-owned private seed, not cleared by the builder.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithEd25519(ReadOnlySpan<byte> privateKey)
        {
            var value = new Ed25519CertificateSigner(privateKey);
            this.ReleaseOwnedKeys();
            this.ownedSigner = value;
            this.subjectSigner = value;
            return this;
        }

        /// <summary>Generates a builder-owned ML-DSA subject key.</summary>
        /// <param name="algorithm">The ML-DSA variant.</param>
        /// <returns>This builder.</returns>
        /// <exception cref="PlatformNotSupportedException">ML-DSA is unavailable.</exception>
        public ICertificateRequestBuilder WithMLDsa(MLDsaAlgorithm algorithm)
        {
            if (!MLDsa.IsSupported)
                throw new PlatformNotSupportedException("ML-DSA is not supported on this platform.");
            var key = MLDsa.GenerateKey(algorithm);
            this.ReleaseOwnedKeys();
            this.ownedMlDsa = key;
            this.ownedSigner = new MLDsaCertificateSigner(key);
            this.subjectSigner = this.ownedSigner;
            return this;
        }

        /// <summary>
        /// Sets the extended key usage extension from raw object identifiers.
        /// </summary>
        /// <param name="enhancedKeyUsages">The usages, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithEnhancedKeyUsages(params Oid[] enhancedKeyUsages)
        {
            foreach (Oid id in enhancedKeyUsages)
            {
                if (!this.enhancedKeyUsage.Contains(id))
                {
                    this.enhancedKeyUsage.Add(id);
                }
            }

            return this;
        }

        /// <summary>
        /// Sets the enhanced key usages for the certificate with critical flag.
        /// </summary>
        /// <param name="critical">Whether the extension is critical.</param>
        /// <param name="enhancedKeyUsages">The enhanced key usages.</param>
        /// <returns>This builder instance.</returns>
        /// <remarks>
        /// <example>
        /// <code lang="csharp">
        /// using var cert = new CertificateRequestBuilder()
        ///     .WithSubject("CN=Test Server")
        ///     .WithEnhancedKeyUsages(critical: true, EnhancedKeyUsageOids.ServerAuthentication)
        ///     .WithRsa(2048)
        ///     .BuildCertificate();
        /// </code>
        /// </example>
        /// </remarks>
        public ICertificateRequestBuilder WithEnhancedKeyUsages(bool critical, params EnhancedKeyUsageOids[] enhancedKeyUsages)
        {
            this.isEnhancedKeyUsageCritical = critical;
            return this.WithEnhancedKeyUsages(enhancedKeyUsages);
        }

        /// <summary>
        /// Sets the extended key usage extension from the named usages.
        /// </summary>
        /// <param name="enhancedKeyUsages">The usages, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithEnhancedKeyUsages(params EnhancedKeyUsageOids[] enhancedKeyUsages)
        {
            foreach (EnhancedKeyUsageOids enumeration in enhancedKeyUsages)
            {
                Oid id;
                switch (enumeration)
                {
                    case EnhancedKeyUsageOids.ClientAuthentication:
                        id = new Oid(Oids.ClientAuthentication);
                        break;

                    case EnhancedKeyUsageOids.CodeSigning:
                        id = new Oid(Oids.CodeSigning);
                        break;

                    case EnhancedKeyUsageOids.SecureEmail:
                        id = new Oid(Oids.SecureEmail);
                        break;

                    case EnhancedKeyUsageOids.ServerAuthentication:
                        id = new Oid(Oids.ServerAuthentication);
                        break;

                    case EnhancedKeyUsageOids.TimestampSigning:
                        id = new Oid(Oids.TimeStamping);
                        break;

                    default:
                        throw new NotSupportedException();
                }

                if (!this.enhancedKeyUsage.Contains(id))
                {
                    this.enhancedKeyUsage.Add(id);
                }
            }

            return this;
        }

        /// <summary>
        /// Sets the key usage extension.
        /// </summary>
        /// <param name="flags">The permitted key usages.</param>
        /// <param name="critical">Whether the extension is marked critical.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithKeyUsage(X509KeyUsageFlags flags, bool critical = false)
        {
            this.keyUsage = flags;
            this.isKeyUsageCritical = critical;
            return this;
        }

        /// <summary>
        /// Sets the hash the request is signed with.
        /// </summary>
        /// <param name="name">The hash algorithm name.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSigningAlgorithm(HashAlgorithmName name)
        {
            if (name != HashAlgorithmName.SHA256 && name != HashAlgorithmName.SHA384 &&
                name != HashAlgorithmName.SHA512)
            {
                throw new NotSupportedException(
                    "Certificate signing requires SHA-256, SHA-384, or SHA-512.");
            }

            this.signingAlgo = name;
            if (this.rsa is not null)
            {
                this.ownedSigner?.Dispose();
                this.ownedSigner = new RsaCertificateSigner(this.rsa, this.rsaSignaturePadding, name);
                this.subjectSigner = this.ownedSigner;
            }
            else if (this.ecdsa is not null)
            {
                this.ownedSigner?.Dispose();
                this.ownedSigner = new ECDsaCertificateSigner(this.ecdsa, name);
                this.subjectSigner = this.ownedSigner;
            }

            return this;
        }

        /// <summary>
        /// Adds raw extensions, replacing any extension previously added.
        /// </summary>
        /// <param name="extensions">The extensions, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithExtensions(params X509Extension[] extensions)
        {
            foreach (X509Extension ext in extensions)
            {
                if (!this.extensions.Contains(ext))
                {
                    this.extensions.Add(ext);
                }
            }

            return this;
        }

        /// <summary>
        /// Sets the certificate policies extension.
        /// </summary>
        /// <param name="policies">The policy object identifiers, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithCertificatePolicies(params Oid[] policies)
        {
            if (policies.Length == 0)
                return this;

            var encodedPolicies = new List<byte>();
            foreach (var policy in policies)
            {
                if (policy.Value.IsNullOrWhiteSpace())
                    throw new ArgumentException("Certificate policy OIDs must have a value.", nameof(policies));

                encodedPolicies.AddRange(EncodeSequence(EncodeOid(policy.Value!)));
            }

            this.extensions.Add(new X509Extension("2.5.29.32", EncodeSequence([.. encodedPolicies]), critical: false));
            return this;
        }

        /// <summary>
        /// Sets the basic constraints path length, which bounds how far down a chain
        /// this certificate may sign.
        /// </summary>
        /// <param name="pathLengthConstraint">The number of intermediate certificates allowed below this one.</param>
        /// <param name="critical">Whether the basic constraints extension is marked critical.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithPathLengthConstraint(int pathLengthConstraint, bool critical)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(pathLengthConstraint);

            this.pathLengthConstraint = pathLengthConstraint;
            this.hasPathConstraint = true;
            this.isPathConstraintCritical = critical;

            return this;
        }

        /// <summary>
        /// Signs the certificate with an existing issuer rather than with the builder's
        /// own key, which is what produces a chain.
        /// </summary>
        /// <param name="issuer">
        /// The issuing certificate. It must carry a private key, or this method
        /// rejects it. The caller retains ownership and must keep it usable until
        /// <see cref="BuildCertificate"/> completes.
        /// </param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithIssuer(X509Certificate2 issuer)
        {
            ArgumentNullException.ThrowIfNull(issuer);
            if (!issuer.HasPrivateKey)
            {
                throw new ArgumentException("The issuer certificate has no private key.", nameof(issuer));
            }

            var constraints = issuer.Extensions.OfType<X509BasicConstraintsExtension>()
                .FirstOrDefault();
            if (constraints is null || !constraints.CertificateAuthority)
            {
                throw new ArgumentException("The issuer certificate is not a certificate authority.", nameof(issuer));
            }

            var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
            {
                throw new ArgumentException("The issuer cannot sign certificates.", nameof(issuer));
            }

            this.signer = issuer;
            this.issuerSigner = null;
            return this;
        }

        /// <summary>Sets an issuer certificate and matching caller-owned signer.</summary>
        /// <param name="issuer">The issuer certificate.</param>
        /// <param name="issuerSigner">The issuer signer; remains caller-owned.</param>
        /// <returns>This builder.</returns>
        /// <remarks>The signer must match the issuer's public key. Parameterized custom signers are unsupported; use <see cref="RsaCertificateSigner"/> for RSA-PSS.</remarks>
        public ICertificateRequestBuilder WithIssuer(X509Certificate2 issuer, ICertificateSigner issuerSigner)
        {
            ArgumentNullException.ThrowIfNull(issuer);
            ArgumentNullException.ThrowIfNull(issuerSigner);
            if (!issuerSigner.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(issuer.PublicKey.ExportSubjectPublicKeyInfo()))
                throw new ArgumentException("The issuer signer public key does not match the issuer certificate.", nameof(issuerSigner));
            var constraints = issuer.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            if (constraints is null || !constraints.CertificateAuthority)
                throw new ArgumentException("The issuer certificate is not a certificate authority.", nameof(issuer));
            var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            if (usage is not null && !usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign))
                throw new ArgumentException("The issuer cannot sign certificates.", nameof(issuer));
            this.signer = issuer;
            this.issuerSigner = issuerSigner;
            return this;
        }

        /// <summary>
        /// Sets the authority information access OCSP responder locations.
        /// </summary>
        /// <param name="urls">The responder URLs.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithOcspUrls(params Uri[] urls)
        {
            foreach (var url in urls)
                this.authorityInformationAccess.Add(("1.3.6.1.5.5.7.48.1", url));

            return this;
        }

        /// <summary>
        /// Sets the certificate policies issuer alternative name locations.
        /// </summary>
        /// <param name="urls">The issuer URLs.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithCaIssuerUrls(params Uri[] urls)
        {
            foreach (var url in urls)
                this.authorityInformationAccess.Add(("1.3.6.1.5.5.7.48.2", url));

            return this;
        }

        /// <summary>
        /// Sets the subject distinguished name.
        /// </summary>
        /// <param name="subject">The subject, in the platform's <c>X500DistinguishedName</c> syntax.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSubject(string subject)
        {
            this.subject = subject;
            return this;
        }

        /// <summary>
        /// Sets the start of the validity period.
        /// </summary>
        /// <param name="startAt">The first instant the certificate is valid at.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithStartDate(DateTimeOffset startAt)
        {
            this.notBefore = startAt;
            return this;
        }

        /// <summary>
        /// Sets the end of the validity period.
        /// </summary>
        /// <param name="endAt">The first instant the certificate is no longer valid at.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithEndDate(DateTimeOffset endAt)
        {
            this.notAfter = endAt;
            return this;
        }

        /// <summary>
        /// Sets both ends of the validity period at once.
        /// </summary>
        /// <param name="startAt">The first instant the certificate is valid at.</param>
        /// <param name="endAt">The first instant the certificate is no longer valid at.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithDateRange(DateTimeOffset startAt, DateTimeOffset endAt)
        {
            this.notBefore = startAt;
            this.notAfter = endAt;

            return this;
        }

        /// <summary>
        /// Sets the serial number from a 32-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSerialNumber(int serialNumber)
        {
            if (serialNumber < 1)
                throw new ArgumentOutOfRangeException(nameof(serialNumber), serialNumber, "serialNumber must be greater than 0");

            this.serialNumber = EncodePositiveSerial((uint)serialNumber, nameof(serialNumber));
            return this;
        }

        /// <summary>
        /// Sets the serial number from a 64-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSerialNumber(long serialNumber)
        {
            if (serialNumber < 1)
                throw new ArgumentOutOfRangeException(nameof(serialNumber), serialNumber, "serialNumber must be greater than 0");

            this.serialNumber = EncodePositiveSerial((ulong)serialNumber, nameof(serialNumber));
            return this;
        }

        /// <summary>
        /// Sets the serial number from an unsigned 32-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSerialNumber(uint serialNumber)
        {
            this.serialNumber = EncodePositiveSerial(serialNumber, nameof(serialNumber));
            return this;
        }

        /// <summary>
        /// Sets the serial number from an unsigned 64-bit value.
        /// </summary>
        /// <param name="serialNumber">The serial number.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSerialNumber(ulong serialNumber)
        {
            this.serialNumber = EncodePositiveSerial(serialNumber, nameof(serialNumber));
            return this;
        }

        /// <summary>
        /// Sets the serial number from its big endian encoding.
        /// </summary>
        /// <param name="serialNumber">The serial number bytes, most significant first.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithSerialNumber(byte[] serialNumber)
        {
            ArgumentNullException.ThrowIfNull(serialNumber);

            if (serialNumber.Length is < 1 or > 20)
            {
                throw new ArgumentOutOfRangeException(nameof(serialNumber), "The serial number must contain from one to twenty bytes.");
            }

            if ((serialNumber[0] & 0x80) != 0 || serialNumber.All(static value => value == 0))
            {
                throw new ArgumentException("The serial number must be a positive, nonzero integer.", nameof(serialNumber));
            }

            this.serialNumber = [.. serialNumber];
            return this;
        }

        /// <summary>
        /// Sets the uniform resource identifier subject alternative names.
        /// </summary>
        /// <param name="uris">The URIs, or <see langword="null"/> for none.</param>
        /// <returns>This builder.</returns>
        public ICertificateRequestBuilder WithUrls(params Uri[]? uris)
        {
            if (!(uris?.Length > 0))
            {
                return this;
            }

            foreach (Uri uri in uris)
            {
                this.sanBuilder.AddUri(uri);
            }

            return this;
        }

        private static X509SignatureGenerator ResolveGenerator(ICertificateSigner value)
        {
            return value switch
            {
                RsaCertificateSigner rsaSigner => new FixedHashGenerator(
                    X509SignatureGenerator.CreateForRSA(rsaSigner.Key, rsaSigner.Padding), rsaSigner.Hash),
                ECDsaCertificateSigner ecdsaSigner => new FixedHashGenerator(
                    X509SignatureGenerator.CreateForECDsa(ecdsaSigner.Key), ecdsaSigner.Hash),
                MLDsaCertificateSigner mlSigner => X509SignatureGenerator.CreateForMLDsa(mlSigner.Key),
                _ when value.SignatureAlgorithmParameters is not null =>
                    throw new NotSupportedException("Parameterized custom signers are not supported; use RsaCertificateSigner for RSA-PSS."),
                _ => new CertificateSignerGeneratorAdapter(value),
            };
        }

        private static X509Certificate2 AttachSubjectKey(X509Certificate2 certificate, ICertificateSigner value)
        {
            return value switch
            {
                RsaCertificateSigner rsaSigner => certificate.CopyWithPrivateKey(rsaSigner.Key),
                ECDsaCertificateSigner ecdsaSigner => certificate.CopyWithPrivateKey(ecdsaSigner.Key),
                MLDsaCertificateSigner mlSigner => certificate.CopyWithPrivateKey(mlSigner.Key),
                _ => X509CertificateLoader.LoadCertificate(certificate.RawData),
            };
        }

        private static X509Extension BuildAuthorityInformationAccess(IEnumerable<(string methodOid, Uri location)> descriptions)
        {
            return new X509Extension(
                "1.3.6.1.5.5.7.1.1",
                EncodeSequence([.. descriptions.SelectMany(static description => CreateAccessDescription(description.methodOid, description.location))]),
                critical: false);
        }

        private static byte[] CreateSerialNumber()
        {
            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7f;

            if (serial.All(static value => value == 0))
            {
                serial[^1] = 1;
            }

            return serial;
        }

        private static byte[] EncodePositiveSerial(ulong serialNumber, string parameterName)
        {
            if (serialNumber == 0 || serialNumber > long.MaxValue)
            {
                throw new ArgumentOutOfRangeException(parameterName, "The serial number must be a positive DER integer.");
            }

            Span<byte> encoded = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64BigEndian(encoded, serialNumber);
            var offset = 0;
            while (encoded[offset] == 0)
            {
                offset++;
            }

            return encoded[offset..].ToArray();
        }

        private static byte[] CreateAccessDescription(string methodOid, Uri location)
        {
            var method = EncodeOid(methodOid);
            var uri = EncodeContextSpecificPrimitive(6, System.Text.Encoding.ASCII.GetBytes(location.AbsoluteUri));
            return EncodeSequence([.. method, .. uri]);
        }

        private static byte[] EncodeOid(string oid)
        {
            var encodedParts = oid.Split('.');

            if (encodedParts.Length < 2)
            {
                throw new ArgumentException("The OID is invalid.", nameof(oid));
            }

            var parts = new ulong[encodedParts.Length];

            for (var index = 0; index < encodedParts.Length; index++)
            {
                if (!ulong.TryParse(encodedParts[index], out parts[index]))
                {
                    throw new ArgumentException("The OID is invalid.", nameof(oid));
                }
            }

            if (parts[0] > 2 || (parts[0] < 2 && parts[1] > 39) ||
                (parts[0] == 2 && parts[1] > ulong.MaxValue - 80))
            {
                throw new ArgumentException("The OID is invalid.", nameof(oid));
            }

            var body = new List<byte>();
            body.AddRange(EncodeBase128((parts[0] * 40) + parts[1]));

            foreach (var part in parts.Skip(2))
            {
                body.AddRange(EncodeBase128(part));
            }

            return EncodeTlv(0x06, [.. body]);
        }

        private static byte[] EncodeSequence(byte[] value)
            => EncodeTlv(0x30, value);

        private static byte[] EncodeContextSpecificPrimitive(int tag, byte[] value)
            => EncodeTlv(0x80 | tag, value);

        private static byte[] EncodeTlv(int tag, byte[] value)
        {
            var length = EncodeLength(value.Length);
            return [(byte)tag, .. length, .. value];
        }

        private static byte[] EncodeLength(int length)
        {
            if (length < 128)
                return [(byte)length];

            var bytes = BitConverter.GetBytes(length).Reverse().SkipWhile(static b => b == 0).ToArray();
            return [(byte)(0x80 | bytes.Length), .. bytes];
        }

        private static Stack<byte> EncodeBase128(ulong value)
        {
            var parts = new Stack<byte>();
            parts.Push((byte)(value & 0x7f));
            value >>= 7;
            while (value > 0)
            {
                parts.Push((byte)(0x80 | (value & 0x7f)));
                value >>= 7;
            }

            return parts;
        }

        private X509Certificate2 CreateLegacyIssuedCertificate(DateTimeOffset notBefore, DateTimeOffset notAfter, byte[] serial)
        {
            if (this.request!.PublicKey.Oid.Value == this.signer!.PublicKey.Oid.Value)
                return this.request.Create(this.signer, notBefore, notAfter, serial);
            using var issuerRsa = this.signer.GetRSAPrivateKey();
            if (issuerRsa is not null)
                return this.request.Create(this.signer.SubjectName, X509SignatureGenerator.CreateForRSA(issuerRsa, RSASignaturePadding.Pkcs1), notBefore, notAfter, serial);
            using var issuerEcdsa = this.signer.GetECDsaPrivateKey();
            if (issuerEcdsa is not null)
                return this.request.Create(this.signer.SubjectName, X509SignatureGenerator.CreateForECDsa(issuerEcdsa), notBefore, notAfter, serial);
            throw new NotSupportedException("The issuer key algorithm is unsupported.");
        }

        private void ReleaseOwnedKeys()
        {
            this.ownedSigner?.Dispose();
            this.ownedSigner = null;
            this.subjectSigner = null;
            this.ownedMlDsa?.Dispose();
            this.ownedMlDsa = null;
            this.rsa?.Dispose();
            this.rsa = null;
            this.ecdsa?.Dispose();
            this.ecdsa = null;
        }
    }
}
#pragma warning restore SYSLIB5006
