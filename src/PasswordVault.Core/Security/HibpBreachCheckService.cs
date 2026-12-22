using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using PasswordVault.Core.Models;

namespace PasswordVault.Core.Security;

public sealed record BreachedEntryFinding(
    VaultEntry Entry,
    long BreachCount);

public sealed record BreachCheckReport(
    int CheckedLoginCount,
    int UniquePrefixesQueried,
    IReadOnlyList<BreachedEntryFinding> BreachedEntries);

/// <summary>
/// Checks login passwords against the Have I Been Pwned Pwned Passwords range API using k-Anonymity:
/// only the first 5 characters of a SHA-1 hash are ever sent (with Add-Padding: true), and full hashes
/// or passwords never leave the device.
/// </summary>
public sealed class HibpBreachCheckService
{
    private static readonly HttpClient DefaultHttpClient = CreateDefaultClient();
    private readonly Func<string, CancellationToken, Task<string>> _rangeFetcher;

    public HibpBreachCheckService(Func<string, CancellationToken, Task<string>>? rangeFetcher = null)
    {
        _rangeFetcher = rangeFetcher ?? FetchRangeFromHibpAsync;
    }

    public static (string Prefix, string Suffix) SplitSha1PrefixSuffix(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        byte[] utf8 = Encoding.UTF8.GetBytes(password);
        try
        {
            Span<byte> hash = stackalloc byte[20];
            SHA1.HashData(utf8, hash);
            string hex = Convert.ToHexString(hash); // Uppercase 40-char hex
            return (hex[..5], hex[5..]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(utf8);
        }
    }

    public async Task<BreachCheckReport> CheckDocumentAsync(
        VaultDocument document,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);

        List<VaultEntry> logins = document.Entries
            .Where(e => !e.IsDeleted && e.EntryType == VaultEntryType.Login && !string.IsNullOrEmpty(e.Password))
            .Select(e => e.Clone())
            .ToList();

        if (logins.Count == 0)
        {
            return new BreachCheckReport(0, 0, []);
        }

        var entryHashes = logins
            .Select(entry =>
            {
                (string prefix, string suffix) = SplitSha1PrefixSuffix(entry.Password);
                return (Entry: entry, Prefix: prefix, Suffix: suffix);
            })
            .ToList();

        var suffixCountsByPrefix = new Dictionary<string, Dictionary<string, long>>(StringComparer.OrdinalIgnoreCase);

        foreach (string prefix in entryHashes.Select(x => x.Prefix).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            cancellationToken.ThrowIfCancellationRequested();
            string rawRange = await _rangeFetcher(prefix, cancellationToken).ConfigureAwait(false);
            suffixCountsByPrefix[prefix] = ParseRangeResponse(rawRange);
        }

        var findings = new List<BreachedEntryFinding>();
        foreach (var item in entryHashes)
        {
            if (suffixCountsByPrefix.TryGetValue(item.Prefix, out var suffixes) &&
                suffixes.TryGetValue(item.Suffix, out long count) &&
                count > 0)
            {
                findings.Add(new BreachedEntryFinding(item.Entry, count));
            }
        }

        List<BreachedEntryFinding> ordered = findings
            .OrderByDescending(f => f.BreachCount)
            .ThenBy(f => f.Entry.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new BreachCheckReport(logins.Count, suffixCountsByPrefix.Count, ordered);
    }

    public static Dictionary<string, long> ParseRangeResponse(string? responseText)
    {
        var result = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(responseText))
        {
            return result;
        }

        using var reader = new StringReader(responseText);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0) continue;

            string suffix = line[..colon].Trim();
            string countPart = line[(colon + 1)..].Trim();
            if (suffix.Length == 35 &&
                long.TryParse(countPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out long count) &&
                count > 0)
            {
                result[suffix] = count;
            }
        }

        return result;
    }

    private static async Task<string> FetchRangeFromHibpAsync(string prefix, CancellationToken cancellationToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.pwnedpasswords.com/range/{prefix}");
        req.Headers.TryAddWithoutValidation("Add-Padding", "true");
        using HttpResponseMessage resp = await DefaultHttpClient.SendAsync(req, cancellationToken).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
    }

    private static HttpClient CreateDefaultClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
        client.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "Vaultiq-PasswordManager/1.4");
        return client;
    }
}
