namespace NTech.CA.Models.Database
{
    public class CertificateEntity
    {
        public int Id { get; set; }
        public string CommonName { get; set; } = string.Empty;
        public string SerialNumber { get; set; } = string.Empty;
        public string CertificatePem { get; set; } = string.Empty;
        public string PrivateKeyPem { get; set; } = string.Empty;
        public DateTime IssuedAt { get; set; }
        public DateTime ExpiresAt { get; set; }
        public bool IsRevoked { get; set; } = false;
        public DateTime? RevokedAt { get; set; }
        public string? RevocationReason { get; set; }

    }
}
