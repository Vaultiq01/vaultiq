using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace PasswordVault.Core.Security;

public sealed record ParsedTotpConfig(
    string NormalizedBase32Secret,
    int Digits,
    int PeriodSeconds,
    string Algorithm,
    string? Issuer,
    string? Account);

public sealed record TotpCodeResult(
    string Code,
    int SecondsRemaining,
    int PeriodSeconds)
{
    public string FormattedCode => Code.Length == 6
        ? $"{Code[..3]} {Code[3..]}"
        : Code.Length == 8
            ? $"{Code[..4]} {Code[4..]}"
            : Code;
}

/// <summary>
/// Implements RFC 6238 TOTP generation and otpauth:// URI parsing compatible with Google Authenticator.
/// </summary>
public sealed class TotpService
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public ParsedTotpConfig ParseInput(string input)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(input);
        string trimmed = input.Trim();

        if (trimmed.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            return ParseOtpAuthUri(trimmed);
        }

        string normalized = NormalizeBase32(trimmed);
        // Validate by decoding
        byte[] decoded = Base32Decode(normalized);
        if (decoded.Length == 0)
        {
            throw new FormatException("Ogiltig Base32-hemlighet för 2FA.");
        }

        return new ParsedTotpConfig(normalized, Digits: 6, PeriodSeconds: 30, Algorithm: "SHA1", Issuer: null, Account: null);
    }

    public ParsedTotpConfig ParseOtpAuthUri(string uriString)
    {
        if (!Uri.TryCreate(uriString, UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, "otpauth", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException("Ogiltig otpauth://-länk.");
        }

        if (!string.Equals(uri.Host, "totp", StringComparison.OrdinalIgnoreCase))
        {
            throw new NotSupportedException($"Endast otpauth://totp/ stöds (fick {uri.Host}).");
        }

        string label = Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
        string? labelIssuer = null;
        string? account = null;
        if (!string.IsNullOrEmpty(label))
        {
            int colonIdx = label.IndexOf(':');
            if (colonIdx >= 0)
            {
                labelIssuer = label[..colonIdx].Trim();
                account = label[(colonIdx + 1)..].Trim();
            }
            else
            {
                account = label.Trim();
            }
        }

        var query = ParseQueryString(uri.Query);
        if (!query.TryGetValue("secret", out string? rawSecret) || string.IsNullOrWhiteSpace(rawSecret))
        {
            throw new FormatException("otpauth://-länken saknar 'secret'-parameter.");
        }

        string normalizedSecret = NormalizeBase32(rawSecret);
        byte[] decoded = Base32Decode(normalizedSecret);
        if (decoded.Length == 0)
        {
            throw new FormatException("Ogiltig Base32-hemlighet i otpauth://-länken.");
        }

        int digits = 6;
        if (query.TryGetValue("digits", out string? digitsStr) && int.TryParse(digitsStr, out int parsedDigits))
        {
            if (parsedDigits is not (6 or 8))
            {
                throw new FormatException("Endast 6 eller 8 siffror stöds för TOTP.");
            }
            digits = parsedDigits;
        }

        int period = 30;
        if (query.TryGetValue("period", out string? periodStr) && int.TryParse(periodStr, out int parsedPeriod))
        {
            if (parsedPeriod < 5 || parsedPeriod > 300)
            {
                throw new FormatException("TOTP-perioden måste vara mellan 5 och 300 sekunder.");
            }
            period = parsedPeriod;
        }

        string algorithm = "SHA1";
        if (query.TryGetValue("algorithm", out string? algStr) && !string.IsNullOrWhiteSpace(algStr))
        {
            algorithm = algStr.Trim().ToUpperInvariant() switch
            {
                "SHA1" => "SHA1",
                "SHA256" => "SHA256",
                "SHA512" => "SHA512",
                _ => throw new NotSupportedException($"TOTP-algoritmen '{algStr}' stöds inte.")
            };
        }

        string? issuer = query.TryGetValue("issuer", out string? qIssuer) && !string.IsNullOrWhiteSpace(qIssuer)
            ? qIssuer.Trim()
            : labelIssuer;

        return new ParsedTotpConfig(normalizedSecret, digits, period, algorithm, issuer, account);
    }

    public string BuildOtpAuthUri(
        string issuer,
        string account,
        string base32Secret,
        int digits = 6,
        int periodSeconds = 30,
        string algorithm = "SHA1")
    {
        string normalizedSecret = NormalizeBase32(base32Secret);
        string safeIssuer = string.IsNullOrWhiteSpace(issuer) ? "Losenordsvalv" : issuer.Trim();
        string safeAccount = string.IsNullOrWhiteSpace(account) ? "konto" : account.Trim();
        string label = $"{Uri.EscapeDataString(safeIssuer)}:{Uri.EscapeDataString(safeAccount)}";

        return $"otpauth://totp/{label}?secret={normalizedSecret}&issuer={Uri.EscapeDataString(safeIssuer)}&algorithm={algorithm.ToUpperInvariant()}&digits={digits}&period={periodSeconds}";
    }

    public TotpCodeResult GenerateCode(
        string secretOrUri,
        DateTimeOffset? utcNow = null,
        int digits = 6,
        int periodSeconds = 30,
        string algorithm = "SHA1")
    {
        string normalizedSecret;
        if (secretOrUri.Trim().StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            ParsedTotpConfig parsed = ParseOtpAuthUri(secretOrUri);
            normalizedSecret = parsed.NormalizedBase32Secret;
            digits = parsed.Digits;
            periodSeconds = parsed.PeriodSeconds;
            algorithm = parsed.Algorithm;
        }
        else
        {
            normalizedSecret = NormalizeBase32(secretOrUri);
        }

        if (digits is not (6 or 8))
        {
            digits = 6;
        }

        if (periodSeconds < 5 || periodSeconds > 300)
        {
            periodSeconds = 30;
        }

        byte[] key = Base32Decode(normalizedSecret);
        try
        {
            long unixSeconds = (utcNow ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
            long counter = Math.DivRem(unixSeconds, periodSeconds, out long remainder);
            if (unixSeconds < 0 && remainder != 0)
            {
                counter--;
            }

            int elapsedInStep = (int)((unixSeconds % periodSeconds + periodSeconds) % periodSeconds);
            int secondsRemaining = periodSeconds - elapsedInStep;

            Span<byte> counterBytes = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(counterBytes, counter);

            byte[] hash = ComputeHmac(algorithm, key, counterBytes);
            int offset = hash[^1] & 0x0F;
            int binaryCode =
                ((hash[offset] & 0x7F) << 24) |
                ((hash[offset + 1] & 0xFF) << 16) |
                ((hash[offset + 2] & 0xFF) << 8) |
                (hash[offset + 3] & 0xFF);

            int mod = digits == 8 ? 100_000_000 : 1_000_000;
            int otp = binaryCode % mod;
            string code = otp.ToString($"D{digits}");
            return new TotpCodeResult(code, secondsRemaining, periodSeconds);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public string GenerateNewSecret(int byteLength = 20)
    {
        if (byteLength < 10 || byteLength > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(byteLength), "Secret length must be between 10 and 64 bytes.");
        }

        byte[] random = RandomNumberGenerator.GetBytes(byteLength);
        try
        {
            return Base32Encode(random);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(random);
        }
    }

    public bool VerifyCode(
        string secretOrUri,
        string userCode,
        DateTimeOffset? utcNow = null,
        int allowedStepDrift = 1,
        int digits = 6,
        int periodSeconds = 30,
        string algorithm = "SHA1")
    {
        if (string.IsNullOrWhiteSpace(secretOrUri) || string.IsNullOrWhiteSpace(userCode))
        {
            return false;
        }

        string cleanInput = new(userCode.Where(char.IsDigit).ToArray());
        if (cleanInput.Length != digits)
        {
            return false;
        }

        DateTimeOffset baseTime = utcNow ?? DateTimeOffset.UtcNow;
        byte[] inputBytes = Encoding.UTF8.GetBytes(cleanInput);
        bool matched = false;

        for (int drift = -allowedStepDrift; drift <= allowedStepDrift; drift++)
        {
            DateTimeOffset checkTime = baseTime.AddSeconds(drift * periodSeconds);
            TotpCodeResult candidate = GenerateCode(secretOrUri, checkTime, digits, periodSeconds, algorithm);
            byte[] candidateBytes = Encoding.UTF8.GetBytes(candidate.Code);
            if (CryptographicOperations.FixedTimeEquals(inputBytes, candidateBytes))
            {
                matched = true;
            }
        }

        return matched;
    }

    public static IReadOnlyList<string> GenerateRecoveryCodes(int count = 4)
    {
        const string chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var codes = new List<string>(count);
        Span<char> buf = stackalloc char[9];
        for (int i = 0; i < count; i++)
        {
            for (int j = 0; j < 4; j++) buf[j] = chars[RandomNumberGenerator.GetInt32(chars.Length)];
            buf[4] = '-';
            for (int j = 5; j < 9; j++) buf[j] = chars[RandomNumberGenerator.GetInt32(chars.Length)];
            codes.Add(new string(buf));
        }
        return codes;
    }

    public static string HashRecoveryCode(string recoveryCode)
    {
        string normalized = new(recoveryCode
            .Where(char.IsLetterOrDigit)
            .Select(char.ToUpperInvariant)
            .ToArray());

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash);
    }

    public static string Base32Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                sb.Append(Base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
            }
        }

        if (bitsLeft > 0)
        {
            sb.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        }

        return sb.ToString();
    }

    public static string NormalizeBase32(string input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (char c in input)
        {
            if (char.IsWhiteSpace(c) || c == '-' || c == '=')
            {
                continue;
            }
            sb.Append(char.ToUpperInvariant(c));
        }

        return sb.ToString();
    }

    public static byte[] Base32Decode(string base32)
    {
        string clean = NormalizeBase32(base32);
        if (clean.Length == 0)
        {
            return [];
        }

        int byteCount = clean.Length * 5 / 8;
        byte[] output = new byte[byteCount];
        int buffer = 0;
        int bitsLeft = 0;
        int outIndex = 0;

        foreach (char c in clean)
        {
            int val = Base32Alphabet.IndexOf(c);
            if (val < 0)
            {
                throw new FormatException($"Ogiltigt Base32-tecken '{c}'.");
            }

            buffer = (buffer << 5) | val;
            bitsLeft += 5;

            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output[outIndex++] = (byte)((buffer >> bitsLeft) & 0xFF);
            }
        }

        return output;
    }

    private static byte[] ComputeHmac(string algorithm, byte[] key, ReadOnlySpan<byte> data)
    {
        return algorithm.Trim().ToUpperInvariant() switch
        {
            "SHA256" => HMACSHA256.HashData(key, data),
            "SHA512" => HMACSHA512.HashData(key, data),
            _ => HMACSHA1.HashData(key, data)
        };
    }

    private static Dictionary<string, string> ParseQueryString(string query)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(query))
        {
            return dict;
        }

        string trimmed = query.TrimStart('?');
        foreach (string part in trimmed.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq < 0)
            {
                dict[Uri.UnescapeDataString(part)] = string.Empty;
            }
            else
            {
                string key = Uri.UnescapeDataString(part[..eq]);
                string val = Uri.UnescapeDataString(part[(eq + 1)..]);
                dict[key] = val;
            }
        }

        return dict;
    }
}
