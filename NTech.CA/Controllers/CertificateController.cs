using Microsoft.AspNetCore.Mvc;
using NTech.CA.Models.Requests;
using NTech.CA.Models.Responces;
using NTech.CA.Services;
using NTech.CA.Utils;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace NTech.CA.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class CertificateController : ControllerBase
    {
        private readonly CertificateService certificateService;

        public CertificateController(CertificateService certificateService)
        {
            this.certificateService = certificateService;
        }

        [HttpGet("list")]
        public async Task<ActionResult<List<CertResponce>>> ListCertificates(string? searchParam)
        {
            var certs = await certificateService.FindAsync(searchParam);

            return certs.Select(c => new CertResponce(
                    c.Id,
                    c.CommonName,
                    c.SerialNumber,
                    c.IssuedAt,
                    c.ExpiresAt,
                    c.IsRevoked,
                    c.RevokedAt
                ))
                .OrderBy(c => c.Id)
                .ToList();
        }

        [HttpPost("generate")]
        public async Task<ActionResult<GenerateResponce>> GenerateCertificateAsync([FromBody] CertRequest request)
        {
            try
            {
                var certEntity = await certificateService.CreateCertificateAsync(request.CaId, request.Domains);

                return Ok(new GenerateResponce(certEntity.CertificatePem, certEntity.PrivateKeyPem));
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception)
            {
                return StatusCode(500, "An error occurred while generating the certificate.");
            }
        }

        [HttpPost("revoke")]
        public async Task<ActionResult> RevokeCertificateAsync([FromBody] RevokeRequest request)
        {
            try
            {
                await certificateService.RevokeCertificateAsync(request.Id, request.Reason);
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (ArgumentException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception)
            {
                return StatusCode(500, "An error occurred while revoking the certificate.");
            }

            return Ok(new { message = "The certificate has been revoked." });
        }

        [HttpDelete("delete/{id}")]
        public async Task<IActionResult> DeleteCertificate(int id, string commonName)
        {
            try
            {
                await certificateService.DeleteCertificateAsync(id, commonName);
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception)
            {
                return StatusCode(500, "An error occurred while deleting the certificate.");
            }

            return Ok(new { message = "The certificate has been deleted." });
        }

        [HttpGet("pem/{id}")]
        public async Task<ActionResult> GetPemAsString(int id)
        {
            var cert = await certificateService.GetCertificateByIdAsync(id);
            if (cert == null)
                return NotFound("Certificate was not found.");
            if (cert.IsRevoked)
                return NotFound("Certificate has been revoked.");

            return Ok(new
            {
                cert.CommonName,
                cert.CertificatePem,
                cert.PrivateKeyPem
            });
        }

        [HttpGet("download-pem/{id}")]
        public async Task<IActionResult> DownloadPemAsync(int id)
        {
            var cert = await certificateService.GetCertificateByIdAsync(id);
            if (cert == null)
                return NotFound("Certificate was not found.");
            if (cert.IsRevoked)
                return NotFound("Certificate has been revoked.");

            var fileName = $"{cert.CommonName.Replace("*", "wildcard")}.pem";
            var pemContent = cert.CertificatePem + Environment.NewLine + cert.PrivateKeyPem;
            var fileBytes = Encoding.UTF8.GetBytes(pemContent);

            return File(fileBytes, "application/x-pem-file", fileName);
        }

        [HttpGet("download-pfx/{id}")]
        public async Task<IActionResult> DownloadPfxAsync(int id, [FromQuery] string password)
        {
            var cert = await certificateService.GetCertificateByIdAsync(id);
            if (cert == null)
                return NotFound("Certificate was not found.");
            if (cert.IsRevoked)
                return NotFound("Certificate has been revoked.");

            // Loads the cert and key
            var bcCert = CertUtils.FromPemCert(cert.CertificatePem);
            var bcKey = CertUtils.FromPemKey(cert.PrivateKeyPem);

            // Converts the BouncyCastle certificate to X509Certificate2 (without key)
            var certOnly = X509CertificateLoader.LoadCertificate(bcCert.GetEncoded());

            // Converts the private key to RSA and combines it with the certificate
            var rsaKey = DotNetUtilities.ToRSA(bcKey as RsaPrivateCrtKeyParameters);
            var certWithKey = certOnly.CopyWithPrivateKey(rsaKey);

            // Exports as PFX with password
            var pfxBytes = certWithKey.Export(X509ContentType.Pfx, password);

            var fileName = $"{cert.CommonName.Replace("*", "wildcard")}.pfx";
            return File(pfxBytes, "application/x-pkcs12", fileName);
        }

        [HttpGet("download-crt-key/{id}")]
        public async Task<IActionResult> DownloadCrtAndKeyAsync(int id)
        {
            var cert = await certificateService.GetCertificateByIdAsync(id);
            if (cert == null)
                return NotFound("Certificate was not found.");
            if (cert.IsRevoked)
                return NotFound("Certificate has been revoked.");

            using var ms = new MemoryStream();
            using (var archive = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, true))
            {
                // Certifikatfil (.crt)
                var certEntry = archive.CreateEntry($"{cert.CommonName.Replace("*", "wildcard")}.crt");
                using (var entryStream = certEntry.Open())
                using (var writer = new StreamWriter(entryStream))
                    writer.Write(cert.CertificatePem);

                // Nøglefil (.key)
                var keyEntry = archive.CreateEntry($"{cert.CommonName.Replace("*", "wildcard")}.key");
                using (var entryStream = keyEntry.Open())
                using (var writer = new StreamWriter(entryStream))
                    writer.Write(cert.PrivateKeyPem);
            }

            return File(ms.ToArray(), "application/zip", $"{cert.CommonName.Replace("*", "wildcard")}.zip");
        }
    }
}
