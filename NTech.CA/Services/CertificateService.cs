using Microsoft.EntityFrameworkCore;
using NTech.CA.Database;
using NTech.CA.Models.Database;
using NTech.CA.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace NTech.CA.Services
{
    public class CertificateService
    {
        // Search prefixes
        private static readonly string[] Prefixes = { "id:", "cn:", "sn:", "revoked:" };

        private readonly AppDbContext _dbContext;

        public CertificateService(AppDbContext dbContext)
        {
            _dbContext = dbContext;
        }

        /// <summary>
        /// Asynchronously retrieves all certificates from the database.
        /// </summary>
        /// <remarks>This method queries the database for all certificates and returns them as a list. The
        /// result will  be an empty list if no certificates are found.</remarks>
        /// <returns>A task that represents the asynchronous operation. The task result contains a list of  <see
        /// cref="CertificateEntity"/> objects representing all certificates in the database.</returns>
        public async Task<List<CertificateEntity>> GetAllCertificatesAsync()
        {
            return await _dbContext.Certificates.ToListAsync();
        }

        /// <summary>
        /// Retrieves a certificate by its unique identifier.
        /// </summary>
        /// <remarks>This method performs an asynchronous database query to locate the certificate. 
        /// Ensure that the provided <paramref name="id"/> corresponds to a valid certificate in the database.</remarks>
        /// <param name="id">The unique identifier of the certificate to retrieve.</param>
        /// <returns>A <see cref="CertificateEntity"/> representing the certificate with the specified identifier,  or <see
        /// langword="null"/> if no certificate with the given identifier exists.</returns>
        public async Task<CertificateEntity?> GetCertificateByIdAsync(int id)
        {
            return await _dbContext.Certificates.FindAsync(id);
        }

        /// <summary>
        /// Asynchronously searches for certificates based on the specified search criteria.
        /// </summary>
        /// <remarks>The search string can include the following prefixes to specify the field to search:
        /// <list type="bullet"> <item> <term>"id"</term> <description>Searches for certificates by their unique
        /// identifier. The value must be an integer.</description> </item> <item> <term>"cn"</term>
        /// <description>Searches for certificates where the common name contains the specified value.</description>
        /// </item> <item> <term>"sn"</term> <description>Searches for certificates where the serial number contains the
        /// specified value.</description> </item> <item> <term>"revoked"</term> <description>Searches for certificates
        /// based on their revocation status. The value must be a boolean (<see langword="true"/> for revoked, <see
        /// langword="false"/> for not revoked).</description> </item> </list> If no prefix is provided, the method
        /// performs a general search on both the common name and serial number fields.</remarks>
        /// <param name="search">An optional search string used to filter the certificates. The search string can include a prefix to specify
        /// the search field (e.g., "id", "cn", "sn", or "revoked"). If no prefix is provided, the search is performed
        /// on both the common name and serial number fields.</param>
        /// <returns>A task that represents the asynchronous operation. The task result contains a list of <see
        /// cref="CertificateEntity"/> objects that match the search criteria. If no certificates match, an empty list
        /// is returned.</returns>
        public async Task<List<CertificateEntity>> FindAsync(string? search = null)
        {
            var (prefix, value) = SearchUtils.ParseSearch(search, Prefixes);

            return prefix switch
            {
                "id" when int.TryParse(value, out var id) =>
                    await _dbContext.Certificates
                        .Where(c => c.Id == id)
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "cn" =>
                    await _dbContext.Certificates
                        .Where(c => c.CommonName != null && EF.Functions.ILike(c.CommonName, $"%{value}%"))
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "sn" =>
                    await _dbContext.Certificates
                        .Where(c => c.SerialNumber != null && EF.Functions.ILike(c.SerialNumber, $"%{value}%"))
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "revoked" when bool.TryParse(value, out var revoked) =>
                    await _dbContext.Certificates
                        .Where(c => c.IsRevoked == revoked)
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                _ =>
                    await _dbContext.Certificates
                        .Where(c =>
                            (c.CommonName != null && EF.Functions.ILike(c.CommonName, $"%{search}%")) ||
                            (c.SerialNumber != null && EF.Functions.ILike(c.SerialNumber, $"%{search}%")))
                        .OrderBy(c => c.Id)
                        .ToListAsync()
            };
        }

        /// <summary>
        /// Creates a new TLS certificate signed by the specified root Certificate Authority (CA).
        /// </summary>
        /// <remarks>The generated certificate will be valid for two years from the time of creation. The
        /// certificate is  configured for TLS server authentication and includes the specified domains as SANs. The
        /// resulting  certificate and private key are stored in the database.</remarks>
        /// <param name="rootCaId">The unique identifier of the root CA to use for signing the certificate.</param>
        /// <param name="Domains">A list of domain names to include in the certificate. The first domain in the list will be used as the 
        /// Common Name (CN), and all domains will be added as Subject Alternative Names (SANs).</param>
        /// <returns>A <see cref="CertificateEntity"/> representing the newly created certificate, including its PEM-encoded 
        /// certificate and private key.</returns>
        /// <exception cref="ArgumentException">Thrown if <paramref name="Domains"/> is null or empty.</exception>
        /// <exception cref="InvalidOperationException">Thrown if the specified root CA does not exist.</exception>
        public async Task<CertificateEntity> CreateCertificateAsync(int rootCaId ,List<string> Domains)
        {
            if (Domains == null || Domains.Count == 0)
                throw new ArgumentException("You must specify at least one domain.", nameof(Domains));

            var rootCa = await _dbContext.RootCas.FirstOrDefaultAsync(ca => ca.Id == rootCaId && ca.Active);
            if (rootCa == null)
                throw new InvalidOperationException("No active root-CA was found.");

            // Loads the root-CA cert and key
            var bcRootCert = CertUtils.FromPemCert(rootCa.CertificatePem);
            var bcRootKey = CertUtils.FromPemKey(rootCa.PrivateKeyPem);

            // Generates keypair for the new certificate
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new KeyGenerationParameters(new SecureRandom(), 2048));
            var keyPair = keyGen.GenerateKeyPair();

            // Builds the certificate
            var certGen = new X509V3CertificateGenerator();
            var serialNumber = new BigInteger(160, new SecureRandom());
            certGen.SetSerialNumber(serialNumber);
            certGen.SetIssuerDN(bcRootCert.SubjectDN);
            certGen.SetNotBefore(DateTime.UtcNow.AddDays(-1));
            certGen.SetNotAfter(DateTime.UtcNow.AddYears(2));
            certGen.SetSubjectDN(new X509Name($"CN={Domains[0]}"));
            certGen.SetPublicKey(keyPair.Public);
            certGen.SetSignatureAlgorithm("SHA256WithRSA");

            // SAN: All domains from request
            var sanList = Domains
                .Select(d => new GeneralName(GeneralName.DnsName, d))
                .ToArray();
            certGen.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(sanList));

            // KeyUsage: TLS server
            certGen.AddExtension(X509Extensions.KeyUsage, true,
                new KeyUsage(KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment));

            // Extended Key Usage: Server Authentication
            certGen.AddExtension(X509Extensions.ExtendedKeyUsage, false,
                new ExtendedKeyUsage(KeyPurposeID.IdKPServerAuth));

            var bcCert = certGen.Generate(bcRootKey);

            var certPem = CertUtils.ToPem(bcCert);
            var keyPem = CertUtils.ToPem(keyPair.Private);

            var entity = new CertificateEntity
            {
                CommonName = Domains[0],
                SerialNumber = serialNumber.ToString(16),
                CertificatePem = certPem,
                PrivateKeyPem = keyPem,
                IssuedAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.AddYears(2)
            };
            await _dbContext.Certificates.AddAsync(entity);
            await _dbContext.SaveChangesAsync();

            return entity;
        }

        /// <summary>
        /// Revokes a certificate with the specified ID and records the reason for revocation.
        /// </summary>
        /// <remarks>This method marks the certificate as revoked, sets the revocation timestamp to the
        /// current UTC time,  and updates the revocation reason. The changes are persisted to the database.</remarks>
        /// <param name="id">The unique identifier of the certificate to revoke.</param>
        /// <param name="reason">The reason for revoking the certificate. This value cannot be null, empty, or whitespace.</param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException">Thrown if the certificate with the specified <paramref name="id"/> does not exist  or if the certificate is
        /// already revoked.</exception>
        /// <exception cref="ArgumentException">Thrown if <paramref name="reason"/> is null, empty, or consists only of whitespace.</exception>
        public async Task RevokeCertificateAsync(int id, string reason)
        {
            var cert = await _dbContext.Certificates.FindAsync(id);

            if (cert == null)
                throw new InvalidOperationException("Certificate not found.");
            if (cert.IsRevoked)
                throw new InvalidOperationException("Certificate is already revoked.");
            if (string.IsNullOrWhiteSpace(reason))
                throw new ArgumentException("Revocation reason must be provided.", nameof(reason));

            cert.IsRevoked = true;
            cert.RevokedAt = DateTime.UtcNow;
            cert.RevocationReason = reason;

            _dbContext.Certificates.Update(cert);
            await _dbContext.SaveChangesAsync();
        }

        /// <summary>
        /// Deletes a certificate from the database.
        /// </summary>
        /// <remarks>This method removes the certificate with the specified <paramref name="id"/> from the
        /// database. If <paramref name="commonName"/> is provided, the method ensures that the certificate's common
        /// name matches the specified value before proceeding with the deletion.</remarks>
        /// <param name="id">The unique identifier of the certificate to delete.</param>
        /// <param name="commonName">An optional parameter specifying the expected common name of the certificate. If provided, the method
        /// verifies that the certificate's common name matches this value before deletion.</param>
        /// <returns>A task that represents the asynchronous operation.</returns>
        /// <exception cref="InvalidOperationException">Thrown if the certificate with the specified <paramref name="id"/> is not found, or if <paramref
        /// name="commonName"/> is provided and does not match the certificate's common name.</exception>
        public async Task DeleteCertificateAsync(int id, string? commonName = null)
        {
            var cert = await _dbContext.Certificates.FindAsync(id);

            if (cert == null)
                throw new InvalidOperationException("Certificate not found.");
            if (commonName != null && !string.Equals(cert.CommonName, commonName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Common name does not match.");

            _dbContext.Certificates.Remove(cert);
            await _dbContext.SaveChangesAsync();
        }
    }
}
