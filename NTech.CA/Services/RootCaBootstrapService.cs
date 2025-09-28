using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using NTech.CA.Database;
using NTech.CA.Models.Database;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;
using System.Text;

namespace NTech.CA.Services
{
    public class RootCaBootstrapOptions
    {
        public string Subject { get; set; } = "CN=My Local Root CA, O=MyOrg, C=DK";
        public int KeySize { get; set; } = 4096;
        public int ValidYears { get; set; } = 20;
    }

    public class RootCaBootstrapService : IHostedService
    {
        private readonly IServiceScopeFactory _scopeFactory;
        private readonly ILogger<RootCaBootstrapService> _logger;
        private readonly RootCaBootstrapOptions _options;

        public RootCaBootstrapService(
            IServiceScopeFactory scopeFactory,
            ILogger<RootCaBootstrapService> logger,
            IOptions<RootCaBootstrapOptions> options)
        {
            _scopeFactory = scopeFactory;
            _logger = logger;
            _options = options.Value;
        }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            using var scope = _scopeFactory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

            EnsureRootCaExists(db);

            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        private void EnsureRootCaExists(AppDbContext db)
        {
            var existing = db.RootCas.FirstOrDefault(c => c.Active);
            if (existing != null)
            {
                _logger.LogInformation("Aktivt root CA findes allerede (thumbprint {Thumb}).", existing.ThumbprintSha256);
                return;
            }

            _logger.LogWarning("Intet aktivt root CA fundet. Genererer nyt...");

            // 1) Generér nøglepar (RSA)
            var keyGen = new RsaKeyPairGenerator();
            keyGen.Init(new KeyGenerationParameters(new SecureRandom(), _options.KeySize));
            AsymmetricCipherKeyPair keyPair = keyGen.GenerateKeyPair();

            // 2) Byg self-signed root cert med CA-extensions
            var now = DateTime.UtcNow;
            var notBefore = now.AddDays(-1);
            var notAfter = now.AddYears(_options.ValidYears);

            var name = new X509Name(_options.Subject);

            var certGen = new X509V3CertificateGenerator();
            certGen.SetSerialNumber(BigInteger.ProbablePrime(160, new Random()));
            certGen.SetIssuerDN(name);
            certGen.SetSubjectDN(name);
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
            string certPem = ToPem(bcCert);
            string keyPem = ToPem(keyPair); // gemmer hele parret; du kan alternativt gemme kun private nøgle

            // 4) Beregn SHA-256 thumbprint (hex)
            string thumbprint = ComputeSha256Hex(bcCert.GetEncoded());

            // 5) Gem i DB
            var entity = new RootCaEntity
            {
                Subject = _options.Subject,
                CertificatePem = certPem,
                PrivateKeyPem = keyPem,
                ThumbprintSha256 = thumbprint,
                CreatedAt = now,
                ExpiresAt = notAfter,
                Active = true
            };

            db.RootCas.Add(entity);
            db.SaveChanges();

            _logger.LogInformation("Nyt root CA genereret og gemt. Thumbprint: {Thumb}", thumbprint);
        }

        private static string ToPem(object obj)
        {
            using var sw = new StringWriter();
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(obj);
            return sw.ToString();
        }

        private static string ComputeSha256Hex(byte[] der)
        {
            using var sha = SHA256.Create();
            var hash = sha.ComputeHash(der);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (var b in hash) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }
    }

}
