using System.Text;
using PasswordVault.Core.Models;

namespace PasswordVault.Core.Security;

public sealed record CsvImportResult(
    IReadOnlyList<VaultEntry> Entries,
    int SkippedRows,
    string DetectedFormat);

/// <summary>
/// Parses password export CSV files from Chrome, Edge, Firefox, and Bitwarden safely in memory.
/// </summary>
public sealed class CsvImportService
{
    private const int MaxCsvBytes = 20 * 1024 * 1024;
    private readonly TotpService _totp = new();

    public async Task<CsvImportResult> ParseFileAsync(string csvFilePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(csvFilePath);
        var info = new FileInfo(csvFilePath);
        if (!info.Exists)
        {
            throw new FileNotFoundException("CSV-filen hittades inte.", csvFilePath);
        }

        if (info.Length > MaxCsvBytes)
        {
            throw new InvalidOperationException("CSV-filen är för stor (max 20 MB).");
        }

        string content = await File.ReadAllTextAsync(csvFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
        return ParseCsv(content);
    }

    public CsvImportResult ParseCsv(string csvContent)
    {
        if (string.IsNullOrWhiteSpace(csvContent))
        {
            return new CsvImportResult([], 0, "Tom fil");
        }

        List<List<string>> rows = ParseRfc4180Rows(csvContent);
        if (rows.Count < 2)
        {
            return new CsvImportResult([], 0, "Okänd");
        }

        List<string> headers = rows[0].Select(h => h.Trim().Trim('\uFEFF').ToLowerInvariant()).ToList();
        var headerIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < headers.Count; i++)
        {
            headerIndex.TryAdd(headers[i], i);
        }

        string format = DetectFormat(headerIndex);
        var entries = new List<VaultEntry>();
        int skipped = 0;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        for (int r = 1; r < rows.Count; r++)
        {
            List<string> row = rows[r];
            if (row.All(string.IsNullOrWhiteSpace))
            {
                continue;
            }

            string title = GetFirst(row, headerIndex, "name", "title", "account");
            string url = GetFirst(row, headerIndex, "url", "login_uri", "website", "uri");
            string username = GetFirst(row, headerIndex, "username", "login_username", "email", "user");
            string password = GetFirst(row, headerIndex, "password", "login_password");
            string notes = GetFirst(row, headerIndex, "note", "notes", "extra");
            string totpRaw = GetFirst(row, headerIndex, "login_totp", "totp");
            string folder = GetFirst(row, headerIndex, "folder", "grouping", "category");

            if (string.IsNullOrWhiteSpace(title) && !string.IsNullOrWhiteSpace(url))
            {
                title = ExtractHostTitle(url);
            }

            if (string.IsNullOrWhiteSpace(title) && string.IsNullOrWhiteSpace(username) && string.IsNullOrWhiteSpace(password))
            {
                skipped++;
                continue;
            }

            string totpSecret = string.Empty;
            int totpDigits = 6;
            int totpPeriod = 30;
            string totpAlgorithm = "SHA1";
            if (!string.IsNullOrWhiteSpace(totpRaw))
            {
                try
                {
                    ParsedTotpConfig parsed = _totp.ParseInput(totpRaw);
                    totpSecret = parsed.NormalizedBase32Secret;
                    totpDigits = parsed.Digits;
                    totpPeriod = parsed.PeriodSeconds;
                    totpAlgorithm = parsed.Algorithm;
                }
                catch
                {
                    // Keep entry even if an unsupported TOTP format appears in CSV.
                }
            }

            entries.Add(new VaultEntry
            {
                Id = Guid.NewGuid(),
                Title = string.IsNullOrWhiteSpace(title) ? "Importerat konto" : title.Trim(),
                Username = username.Trim(),
                Password = password,
                Url = url.Trim(),
                Notes = notes,
                Category = folder.Trim(),
                TotpSecret = totpSecret,
                TotpDigits = totpDigits,
                TotpPeriodSeconds = totpPeriod,
                TotpAlgorithm = totpAlgorithm,
                CreatedAtUtc = now,
                UpdatedAtUtc = now
            });
        }

        return new CsvImportResult(entries, skipped, format);
    }

    private static string DetectFormat(Dictionary<string, int> headers)
    {
        if (headers.ContainsKey("login_uri") || headers.ContainsKey("login_username"))
            return "Bitwarden";
        if (headers.ContainsKey("httprealm") || headers.ContainsKey("formactionorigin"))
            return "Firefox";
        if (headers.ContainsKey("name") && headers.ContainsKey("url") && headers.ContainsKey("username"))
            return "Chrome / Edge";
        return "Standard CSV";
    }

    private static string GetFirst(List<string> row, Dictionary<string, int> headerIndex, params string[] keys)
    {
        foreach (string key in keys)
        {
            if (headerIndex.TryGetValue(key, out int idx) && idx >= 0 && idx < row.Count)
            {
                string val = row[idx];
                if (!string.IsNullOrEmpty(val))
                {
                    return val;
                }
            }
        }
        return string.Empty;
    }

    private static string ExtractHostTitle(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host.StartsWith("www.", StringComparison.OrdinalIgnoreCase)
                ? uri.Host[4..]
                : uri.Host;
        }
        return url;
    }

    private static List<List<string>> ParseRfc4180Rows(string text)
    {
        var rows = new List<List<string>>();
        var currentRow = new List<string>();
        var field = new StringBuilder();
        bool inQuotes = false;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];

            if (inQuotes)
            {
                if (c == '"')
                {
                    if (i + 1 < text.Length && text[i + 1] == '"')
                    {
                        field.Append('"');
                        i++;
                    }
                    else
                    {
                        inQuotes = false;
                    }
                }
                else
                {
                    field.Append(c);
                }
                continue;
            }

            if (c == '"')
            {
                inQuotes = true;
            }
            else if (c == ',')
            {
                currentRow.Add(field.ToString());
                field.Clear();
            }
            else if (c == '\r')
            {
                if (i + 1 < text.Length && text[i + 1] == '\n')
                {
                    i++;
                }
                currentRow.Add(field.ToString());
                field.Clear();
                rows.Add(currentRow);
                currentRow = [];
            }
            else if (c == '\n')
            {
                currentRow.Add(field.ToString());
                field.Clear();
                rows.Add(currentRow);
                currentRow = [];
            }
            else
            {
                field.Append(c);
            }
        }

        if (field.Length > 0 || currentRow.Count > 0)
        {
            currentRow.Add(field.ToString());
            rows.Add(currentRow);
        }

        return rows;
    }
}
