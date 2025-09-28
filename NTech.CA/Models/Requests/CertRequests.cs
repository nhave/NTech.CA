namespace NTech.CA.Models.Requests
{
    public record CertRequest(int CaId, List<string> Domains);
    public record RevokeRequest(int Id, string Reason);
}
