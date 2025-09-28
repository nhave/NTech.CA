namespace NTech.CA.Models.Requests
{
    public record RootCaRequest
    (
        string Name,
        string? Description,
        CertSubject subject,
        int KeySize = 4096,
        int ValidYears = 20
    );

    public record RootCaDeleteRequest(int Id, string Subject);
}
