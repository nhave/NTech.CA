namespace NTech.CA.Models.Responces
{
    public record RootCaListResponce(int Id, string Name, string? Description, string Subject, bool Active);
    public record RootCaPemResponce(string Subject, string Pem);
}
