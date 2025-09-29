using Microsoft.AspNetCore.Mvc;
using NTech.CA.Models.Requests;
using NTech.CA.Models.Responces;
using NTech.CA.Services;
using System.Text;

namespace NTech.CA.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthorityController : ControllerBase
    {
        private readonly AuthorityService authorityService;

        public AuthorityController(AuthorityService authorityService)
        {
            this.authorityService = authorityService;
        }

        [HttpGet("list")]
        public async Task<ActionResult<List<RootCaListResponce>>> ListAsync(string? searchParam)
        {
            var rootCas = await authorityService.FindAsync(searchParam);

            return Ok(rootCas.Select(c => new RootCaListResponce(
                    c.Id,
                    c.Name,
                    c.Description,
                    c.Subject,
                    c.Active
                ))
                .OrderBy(c => c.Id)
                .ToList());
        }

        [HttpPost("create")]
        public async Task<ActionResult<RootCaPemResponce>> CreateAsync(RootCaRequest rootCaRequest)
        {
            var ca = await authorityService.CreateCaAsync(rootCaRequest.Name, rootCaRequest.Description, rootCaRequest.subject, rootCaRequest.KeySize, rootCaRequest.ValidYears);

            return Ok(new RootCaPemResponce(ca.Subject, ca.CertificatePem));
        }

        [HttpDelete("delete")]
        public async Task<IActionResult> DeleteAsync(RootCaDeleteRequest request)
        {
            try
            {
                await authorityService.DeleteAsync(request.Id, request.Subject);
                return Ok();
            }
            catch (InvalidOperationException ex)
            {
                return BadRequest(ex.Message);
            }
            catch (Exception ex)
            {
                return StatusCode(500, "An error occurred while deleting the root CA: " + ex.Message);
            }
        }

        [HttpGet("rootca-pem/{id}")]
        public async Task<ActionResult<RootCaPemResponce>> GetRootCaPem(int id)
        {
            var rootCa = await authorityService.GetRootCAByIdAsync(id);
            if (rootCa == null)
                return NotFound("Root CA was not found.");
            if (!rootCa.Active)
                return NotFound("Root CA has been disabled.");

            return Ok(new RootCaPemResponce(rootCa.Subject, rootCa.CertificatePem));
        }

        [HttpGet("download-rootca/{id}")]
        public async Task<IActionResult> DownloadRootCaAsync(int id)
        {
            var rootCa = await authorityService.GetRootCAByIdAsync(id);
            if (rootCa == null)
                return NotFound("Root CA was not found.");
            if (!rootCa.Active)
                return NotFound("Root CA has been disabled.");

            // Filename without special characters
            var fileName = rootCa.Subject
                .Replace("CN=", "")
                .Replace("O=", "")
                .Replace("OU=", "")
                .Replace("C=", "")
                .Replace(" ", "_")
                .Replace(",", "") + ".crt";

            // PEM exsists int the database
            var fileBytes = Encoding.UTF8.GetBytes(rootCa.CertificatePem);

            return File(fileBytes, "application/x-x509-ca-cert", fileName);
        }
    }
}
