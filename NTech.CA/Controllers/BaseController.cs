using Microsoft.AspNetCore.Mvc;
using NTech.CA.Database;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.X509;
using System.Security.Cryptography;
using System.Text;

namespace NTech.CA.Controllers
{
    public class BaseController : ControllerBase
    {
        protected readonly AppDbContext _db;

        public BaseController(AppDbContext db)
        {
            this._db = db;
        }

        protected string ComputeSha256Hex(byte[] der)
        {
            using var sha = SHA256.Create();
            var hash = sha.ComputeHash(der);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (var b in hash) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        protected X509Certificate FromPemCert(string pem)
        {
            using var reader = new StringReader(pem);
            var pemReader = new PemReader(reader);
            return (X509Certificate)pemReader.ReadObject();
        }

        protected AsymmetricKeyParameter FromPemKey(string pem)
        {
            using var reader = new StringReader(pem);
            var pemReader = new PemReader(reader);
            var obj = pemReader.ReadObject();
            if (obj is AsymmetricCipherKeyPair kp) return kp.Private;
            if (obj is AsymmetricKeyParameter key) return key;
            throw new InvalidOperationException("Ugyldig nøgle");
        }

        protected string ToPem(object obj)
        {
            using var sw = new StringWriter();
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(obj);
            return sw.ToString();
        }
    }
}
