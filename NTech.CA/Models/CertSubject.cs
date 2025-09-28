namespace NTech.CA.Models
{
    public class CertSubject
    {
        public string CN { get; set; }
        public string O { get; set; }
        public string[]? OU { get; set; }
        public string C { get; set; }

        public override string ToString()
        {
            var parts = new[]
            {
                !string.IsNullOrWhiteSpace(CN) ? $"CN={CN.Trim()}" : null,
                !string.IsNullOrWhiteSpace(O)  ? $"O={O.Trim()}"   : null,
                OU != null && OU.Length > 0    ? string.Join(", ", OU.Where(ou => !string.IsNullOrWhiteSpace(ou)).Select(ou => $"OU={ou.Trim()}")) : null,
                !string.IsNullOrWhiteSpace(C)  ? $"C={C.Trim()}"   : null
            };
            return string.Join(", ", parts.Where(p => p != null));
        }
    }
}
