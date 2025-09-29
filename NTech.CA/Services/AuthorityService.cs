using Microsoft.EntityFrameworkCore;
using NTech.CA.Database;
using NTech.CA.Models;
using NTech.CA.Models.Database;
using NTech.CA.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace NTech.CA.Services
{
    public class AuthorityService
    {
        // Search prefixes
        private static readonly string[] Prefixes = { "id:", "name:", "subject:", "active:" };

        private readonly AppDbContext _dbContext;

        public AuthorityService(AppDbContext dbContext)
        {
            _dbContext = dbContext;
        }

        /// <summary>
        /// Asynchronously retrieves all root certificate authorities (CAs) from the database.
        /// </summary>
        /// <remarks>This method queries the database for all root certificate authorities and returns the
        /// results as a list.  Ensure that the database context is properly configured and accessible before calling
        /// this method.</remarks>
        /// <returns>A task that represents the asynchronous operation. The task result contains a list of  <see
        /// cref="RootCaEntity"/> objects representing all root CAs in the database. If no root CAs are found, the list
        /// will be empty.</returns>
        public async Task<List<RootCaEntity>> GetAllRootCAsAsync()
        {
            return await _dbContext.RootCas.ToListAsync();
        }

        /// <summary>
        /// Retrieves a Root Certificate Authority (CA) entity by its unique identifier.
        /// </summary>
        /// <remarks>This method performs an asynchronous database query to locate the Root CA entity 
        /// with the given identifier. If no entity is found, the method returns <see langword="null"/>.</remarks>
        /// <param name="id">The unique identifier of the Root CA to retrieve.</param>
        /// <returns>A <see cref="RootCaEntity"/> representing the Root CA with the specified identifier,  or <see
        /// langword="null"/> if no matching entity is found.</returns>
        public async Task<RootCaEntity?> GetRootCAByIdAsync(int id)
        {
            return await _dbContext.RootCas.FindAsync(id);
        }

        
        public async Task<List<RootCaEntity>> FindAsync(string? search = null)
        {
            var (prefix, value) = SearchUtils.ParseSearch(search, Prefixes);

            return prefix switch
            {
                "id" when int.TryParse(value, out var id) =>
                    await _dbContext.RootCas
                        .Where(c => c.Id == id)
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "name" =>
                    await _dbContext.RootCas
                        .Where(c => c.Name != null && EF.Functions.ILike(c.Name, $"%{value}%"))
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "subject" =>
                    await _dbContext.RootCas
                        .Where(c => c.Subject != null && EF.Functions.ILike(c.Subject, $"%{value}%"))
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                "active" when bool.TryParse(value, out var active) =>
                    await _dbContext.RootCas
                        .Where(c => c.Active == active)
                        .OrderBy(c => c.Id)
                        .ToListAsync(),

                _ =>
                    await _dbContext.RootCas
                        .Where(c =>
                            (c.Name != null && EF.Functions.ILike(c.Name, $"%{search}%")) ||
                            (c.Subject != null && EF.Functions.ILike(c.Subject, $"%{search}%")))
                        .OrderBy(c => c.Id)
                        .ToListAsync()
            };
        }

        /// <summary>
        /// Creates a new self-signed root Certificate Authority (CA) with the specified parameters.
        /// </summary>
        /// <remarks>This method generates a self-signed root certificate with CA-specific extensions,
        /// including Basic Constraints (CA=true) and Key Usage for certificate signing. The certificate and private key
        /// are stored in PEM format, and the SHA-256 thumbprint of the certificate is computed for identification
        /// purposes. The resulting Certificate Authority is persisted in the database.</remarks>
        /// <param name="name">The name of the Certificate Authority. This value cannot be null or empty.</param>
        /// <param name="description">An optional description of the Certificate Authority. This value can be null.</param>
        /// <param name="subject">The subject details for the certificate, including distinguished name fields such as Common Name (CN),
        /// Organization (O), etc.</param>
        /// <param name="keySize">The size of the RSA key pair to generate, in bits. The default value is 4096. Must be at least 2048 for
        /// security reasons.</param>
        /// <param name="validYears">The number of years the certificate will remain valid. The default value is 20.</param>
        /// <returns>A <see cref="RootCaEntity"/> representing the newly created root Certificate Authority, including its
        /// certificate, private key, and metadata.</returns>
        public async Task<RootCaEntity> CreateCaAsync(string name, string? description, CertSubject subject, int keySize = 4096, int validYears = 20)
        {
            // 1) Generér nøglepar (RSA)
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new KeyGenerationParameters(new SecureRandom(), keySize));
            AsymmetricCipherKeyPair keyPair = keyGen.GenerateKeyPair();

            // 2) Byg self-signed root cert med CA-extensions
            var now = DateTime.UtcNow;
            var notBefore = now.AddDays(-1);
            var notAfter = now.AddYears(validYears);

            var caName = new X509Name(subject.ToString());

            var certGen = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(BigInteger.ProbablePrime(160, new Random()));
            certGen.SetIssuerDN(caName);
            certGen.SetSubjectDN(caName);
            certGen.SetNotBefore(notBefore);
            certGen.SetNotAfter(notAfter);
            certGen.SetPublicKey(keyPair.Public);
            certGen.SetSignatureAlgorithm("SHA256WITHRSA");

            // CA=true og key usages for en root CA
            certGen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
            certGen.AddExtension(
                X509Extensions.KeyUsage,
                true,
                new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));

            // (valgfrit men godt) Subject Key Identifier + Authority Key Identifier
            var subjectKeyId = new SubjectKeyIdentifierStructure(keyPair.Public);
            certGen.AddExtension(X509Extensions.SubjectKeyIdentifier, false, subjectKeyId);
            certGen.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, new AuthorityKeyIdentifierStructure(keyPair.Public));

            X509Certificate bcCert = certGen.Generate(keyPair.Private);

            // 3) Konverter til PEM
            string certPem = CertUtils.ToPem(bcCert);
            string keyPem = CertUtils.ToPem(keyPair); // gemmer hele parret; du kan alternativt gemme kun private nøgle

            // 4) Beregn SHA-256 thumbprint (hex)
            string thumbprint = CertUtils.ComputeSha256Hex(bcCert.GetEncoded());

            // 5) Gem i DB
            var entity = new RootCaEntity
            {
                Name = name,
                Description = description,
                Subject = subject.ToString(),
                CertificatePem = certPem,
                PrivateKeyPem = keyPem,
                ThumbprintSha256 = thumbprint,
                CreatedAt = now,
                ExpiresAt = notAfter,
                Active = true
            };

            await _dbContext.RootCas.AddAsync(entity);
            await _dbContext.SaveChangesAsync();

            return entity;
        }

        /// <summary>
        /// Deletes a root certificate authority (CA) with the specified ID, optionally verifying its subject.
        /// </summary>
        /// <remarks>This method removes the root CA from the database and commits the changes
        /// asynchronously.</remarks>
        /// <param name="id">The unique identifier of the root CA to delete.</param>
        /// <param name="subject">An optional subject name to verify before deletion. If provided, the method ensures that the subject of the
        /// root CA matches the specified value (case-insensitive).</param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException">Thrown if no root CA is found with the specified <paramref name="id"/> or if the provided <paramref
        /// name="subject"/> does not match the subject of the root CA.</exception>
        public async Task DeleteAsync(int id, string? subject = null)
        {
            var ca = await _dbContext.RootCas.FindAsync(id);
            if (ca == null)
                throw new InvalidOperationException($"No root CA found with ID {id}.");
            if (subject != null && !string.Equals(ca.Subject, subject, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"The subject of the root CA with ID {id} does not match the provided subject.");

            _dbContext.RootCas.Remove(ca);
            await _dbContext.SaveChangesAsync();
        }
    }
}
