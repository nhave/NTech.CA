using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.X509;
using System.Security.Cryptography;
using System.Text;

namespace NTech.CA.Utils
{
    public static class CertUtils
    {
        /// <summary>
        /// Computes the SHA-256 hash of the specified byte array and returns the result as a hexadecimal string.
        /// </summary>
        /// <param name="der">The input byte array to compute the hash for. Cannot be <see langword="null"/>.</param>
        /// <returns>A string representing the hexadecimal-encoded SHA-256 hash of the input byte array.</returns>
        public static string ComputeSha256Hex(byte[] der)
        {
            using var sha = SHA256.Create();
            var hash = sha.ComputeHash(der);
            var sb = new StringBuilder(hash.Length * 2);
            foreach (var b in hash) sb.Append(b.ToString("X2"));
            return sb.ToString();
        }

        /// <summary>
        /// Creates an <see cref="X509Certificate"/> instance from a PEM-encoded certificate string.
        /// </summary>
        /// <remarks>The method reads the PEM string and parses it into an <see cref="X509Certificate"/>
        /// object. Ensure the input string is properly formatted and contains a valid certificate.</remarks>
        /// <param name="pem">The PEM-encoded certificate string. This must include the certificate headers and footers (e.g., "-----BEGIN
        /// CERTIFICATE-----").</param>
        /// <returns>An <see cref="X509Certificate"/> object representing the certificate described by the PEM string.</returns>
        public static X509Certificate FromPemCert(string pem)
        {
            using var reader = new StringReader(pem);
            var pemReader = new PemReader(reader);
            return (X509Certificate)pemReader.ReadObject();
        }

        /// <summary>
        /// Parses a PEM-encoded string and extracts an asymmetric key.
        /// </summary>
        /// <remarks>This method supports PEM strings containing either an <see
        /// cref="AsymmetricCipherKeyPair"/>  or a standalone <see cref="AsymmetricKeyParameter"/>. If a key pair is
        /// provided, only the  private key is returned.</remarks>
        /// <param name="pem">The PEM-encoded string containing the key.</param>
        /// <returns>An <see cref="AsymmetricKeyParameter"/> representing the extracted key.  If the PEM contains a key pair, the
        /// private key is returned.</returns>
        /// <exception cref="InvalidOperationException">Thrown if the PEM string does not contain a valid asymmetric key.</exception>
        public static AsymmetricKeyParameter FromPemKey(string pem)
        {
            using var reader = new StringReader(pem);
            var pemReader = new PemReader(reader);
            var obj = pemReader.ReadObject();
            if (obj is AsymmetricCipherKeyPair kp) return kp.Private;
            if (obj is AsymmetricKeyParameter key) return key;
            throw new InvalidOperationException("Invalid key");
        }

        /// <summary>
        /// Converts the specified object to its PEM (Privacy-Enhanced Mail) encoded string representation.
        /// </summary>
        /// <remarks>The PEM format is commonly used to encode cryptographic objects such as keys and
        /// certificates. This method uses a <see cref="PemWriter"/> to perform the encoding.</remarks>
        /// <param name="obj">The object to encode in PEM format. Typically, this is a cryptographic key, certificate, or similar object.</param>
        /// <returns>A string containing the PEM-encoded representation of the specified object.</returns>
        public static string ToPem(object obj)
        {
            using var sw = new StringWriter();
            var pemWriter = new PemWriter(sw);
            pemWriter.WriteObject(obj);
            return sw.ToString();
        }
    }
}
