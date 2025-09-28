using Microsoft.AspNetCore.Mvc;
using NTech.CA.Database;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Ocsp;

namespace NTech.CA.Controllers
{
    [ApiController]
    [Route("api/[controller]")]
    public class OcspController : BaseController
    {
        public OcspController(AppDbContext dbContext) : base(dbContext) { }

        [HttpGet("{serialNumber}")]
        public IActionResult CheckCertStatus(string serialNumber)
        {
            var cert = _db.Certificates.FirstOrDefault(c => c.SerialNumber == serialNumber);

            if (cert == null)
            {
                return Ok(new { Serial = serialNumber, Status = "unknown" });
            }

            if (cert.IsRevoked)
            {
                return Ok(new
                {
                    Serial = cert.SerialNumber,
                    Status = "revoked",
                    RevokedAt = cert.RevokedAt,
                    Reason = cert.RevocationReason
                });
            }

            return Ok(new
            {
                Serial = cert.SerialNumber,
                Status = "good",
                ExpiresAt = cert.ExpiresAt
            });
        }

        [HttpPost]
        public async Task<IActionResult> OcspResponder()
        {
            using var ms = new MemoryStream();
            await Request.Body.CopyToAsync(ms);
            var requestBytes = ms.ToArray();

            // Parse OCSP request
            var ocspReq = new OcspReq(requestBytes);
            var reqList = ocspReq.GetRequestList();
            var certId = reqList[0].GetCertID();

            // Slå serienummer op i DB
            var serialHex = certId.SerialNumber.ToString(16);
            var cert = _db.Certificates.FirstOrDefault(c => c.SerialNumber == serialHex);

            // Byg status
            CertificateStatus status;
            if (cert == null)
                status = new UnknownStatus();
            else if (cert.IsRevoked)
                status = new RevokedStatus(cert.RevokedAt ?? DateTime.UtcNow, CrlReason.PrivilegeWithdrawn);
            else
                status = CertificateStatus.Good;

            // Byg OCSP response
            var rootCa = _db.RootCas.First(c => c.Active);
            var bcRootCert = FromPemCert(rootCa.CertificatePem);
            var bcRootKey = FromPemKey(rootCa.PrivateKeyPem);

            var gen = new BasicOcspRespGenerator(bcRootCert.GetPublicKey());
            gen.AddResponse(certId, status);

            var resp = gen.Generate("SHA256WITHRSA", bcRootKey, new[] { bcRootCert }, DateTime.UtcNow);

            var ocspResp = new OcspResp(new OcspResponse(
                new OcspResponseStatus(OcspResponseStatus.Successful),
                new ResponseBytes(OcspObjectIdentifiers.PkixOcspBasic, new DerOctetString(resp.GetEncoded()))
            ));

            return File(ocspResp.GetEncoded(), "application/ocsp-response");
        }
    }
}
