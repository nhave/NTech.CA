namespace NTech.CA.Models.Database
{
    public class RootCaEntity
    {
        public int Id { get; set; }
        public string Name { get; set; }
        public string? Description { get; set; }
        public string Subject { get; set; } = string.Empty;           // fx "CN=My Local Root CA, O=MyOrg, C=DK"
        public string CertificatePem { get; set; } = string.Empty;    // -----BEGIN CERTIFICATE-----
        public string PrivateKeyPem { get; set; } = string.Empty;     // -----BEGIN PRIVATE KEY----- (eller RSA PRIVATE KEY)
        public string ThumbprintSha256 { get; set; } = string.Empty;  // Hex uden mellemrum
        public DateTime CreatedAt { get; set; }
        public DateTime ExpiresAt { get; set; }
        public bool Active { get; set; } = true;                      // plads til fremtidig rotation
    }
}
