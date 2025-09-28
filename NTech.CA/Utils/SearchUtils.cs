namespace NTech.CA.Utils
{
    public static class SearchUtils
    {
        /// <summary>
        /// Parses the specified search string to extract an optional prefix and the remaining value.
        /// </summary>
        /// <remarks>The method trims leading and trailing whitespace from the search string before
        /// processing. If a prefix is found, it is returned without its trailing character (e.g., "prefix:" becomes
        /// "prefix").</remarks>
        /// <param name="search">The search string to parse. Can be null or empty.</param>
        /// <param name="prefixes">An array of prefixes to check for at the start of the search string. Prefixes are case-insensitive.</param>
        /// <returns>A tuple containing the extracted prefix (without the trailing character) and the remaining value. If no
        /// prefix is found, the prefix is <see langword="null"/> and the value is the trimmed search string. If the
        /// search string is null or whitespace, the prefix is <see langword="null"/> and the value is an empty string.</returns>
        public static (string? Prefix, string Value) ParseSearch(string? search, string[] prefixes)
        {
            if (string.IsNullOrWhiteSpace(search))
                return (null, string.Empty);

            search = search.Trim();

            foreach (var prefix in prefixes)
            {
                if (search.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return (prefix[..^1], search.Substring(prefix.Length).Trim());
                }
            }

            return (null, search);
        }
    }
}
