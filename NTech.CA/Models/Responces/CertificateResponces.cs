namespace NTech.CA.Models.Responces
{
    public record CertResponce(
        int Id,
        string CommonName,
        string SerialNumber,
        DateTime IssuedAt,
        DateTime ExpiresAt,
        bool IsRevoked,
        DateTime? RevokedA
    );
    public record GenerateResponce(string CertificatePem, string PrivateKeyPem);
}
