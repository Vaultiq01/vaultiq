using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace PasswordVault.Core.Models;

/// <summary>
/// Records a previous password value before it was replaced.
/// </summary>
public sealed class PasswordHistoryItem
{
    public string Password { get; set; } = string.Empty;
    public DateTimeOffset ChangedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    public PasswordHistoryItem Clone() => new()
    {
        Password = Password,
        ChangedAtUtc = ChangedAtUtc
    };
}

/// <summary>
/// Categorizes the type of sensitive item stored in a vault entry.
/// Numeric values are preserved for backward compatibility with v1.0/v1.1 vaults.
/// </summary>
public enum VaultEntryType
{
    Login = 0,
    Card = 1,
    SecureNote = 2
}

/// <summary>
/// Represents a single entry (login, payment card, or secure note) stored in the encrypted vault.
/// </summary>
public sealed class VaultEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public VaultEntryType EntryType { get; set; } = VaultEntryType.Login;
    public string Title { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public List<string> Tags { get; set; } = [];
    public bool IsFavorite { get; set; }
    public List<PasswordHistoryItem> PasswordHistory { get; set; } = [];

    // Payment card fields (used when EntryType == VaultEntryType.Card)
    public string CardHolderName { get; set; } = string.Empty;
    public string CardNumber { get; set; } = string.Empty;
    public string CardExpiry { get; set; } = string.Empty;
    public string CardCvv { get; set; } = string.Empty;
    public string CardPin { get; set; } = string.Empty;

    /// <summary>
    /// Normalized Base32 secret (or empty if 2FA is not configured) compatible with Google Authenticator.
    /// </summary>
    public string TotpSecret { get; set; } = string.Empty;
    public int TotpDigits { get; set; } = 6;
    public int TotpPeriodSeconds { get; set; } = 30;
    public string TotpAlgorithm { get; set; } = "SHA1";

    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAtUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>
    /// Soft-delete timestamp (tombstone) used so deletions propagate safely during two-way Wi-Fi sync.
    /// </summary>
    public DateTimeOffset? DeletedAtUtc { get; set; }

    [JsonIgnore]
    public bool IsDeleted => DeletedAtUtc.HasValue;

    [JsonIgnore]
    public bool HasTotp => !string.IsNullOrWhiteSpace(TotpSecret);

    [JsonIgnore]
    public string MaskedCardNumber => MaskCardNumber(CardNumber);

    public static string MaskCardNumber(string? cardNumber)
    {
        if (string.IsNullOrWhiteSpace(cardNumber))
        {
            return string.Empty;
        }

        string compact = new(cardNumber.Where(char.IsLetterOrDigit).ToArray());
        if (compact.Length < 4)
        {
            return "••••";
        }

        string last4 = compact[^4..];
        return $"•••• •••• •••• {last4}";
    }

    public VaultEntry Clone() => new()
    {
        Id = Id,
        EntryType = EntryType,
        Title = Title,
        Username = Username,
        Password = Password,
        Url = Url,
        Notes = Notes,
        Category = Category,
        Tags = [.. Tags],
        IsFavorite = IsFavorite,
        PasswordHistory = PasswordHistory.Select(h => h.Clone()).ToList(),
        CardHolderName = CardHolderName,
        CardNumber = CardNumber,
        CardExpiry = CardExpiry,
        CardCvv = CardCvv,
        CardPin = CardPin,
        TotpSecret = TotpSecret,
        TotpDigits = TotpDigits,
        TotpPeriodSeconds = TotpPeriodSeconds,
        TotpAlgorithm = TotpAlgorithm,
        CreatedAtUtc = CreatedAtUtc,
        UpdatedAtUtc = UpdatedAtUtc,
        DeletedAtUtc = DeletedAtUtc
    };
}

/// <summary>
/// Represents the decrypted JSON payload inside the encrypted vault database file.
/// </summary>
public sealed class VaultDocument
{
    public Guid VaultId { get; set; } = Guid.NewGuid();
    public int SchemaVersion { get; set; } = 1;
    public List<VaultEntry> Entries { get; set; } = [];

    /// <summary>
    /// Optional Google Authenticator (TOTP) 2FA gate required after unlocking the vault.
    /// Stored inside the AES-256-GCM encrypted payload.
    /// </summary>
    public bool AppTotpEnabled { get; set; }
    public string AppTotpSecret { get; set; } = string.Empty;
    public List<string> AppTotpRecoveryCodeHashes { get; set; } = [];
    public DateTimeOffset? AppTotpUpdatedAtUtc { get; set; }

    public VaultDocument Clone() => new()
    {
        VaultId = VaultId,
        SchemaVersion = SchemaVersion,
        Entries = Entries.Select(e => e.Clone()).ToList(),
        AppTotpEnabled = AppTotpEnabled,
        AppTotpSecret = AppTotpSecret,
        AppTotpRecoveryCodeHashes = [.. AppTotpRecoveryCodeHashes],
        AppTotpUpdatedAtUtc = AppTotpUpdatedAtUtc
    };
}

/// <summary>
/// Argon2id key derivation parameters stored in the vault header.
/// </summary>
public sealed record Argon2ParametersConfig(
    int MemoryKiB = 65536,
    int Iterations = 3,
    int Parallelism = 4)
{
    public static Argon2ParametersConfig Default { get; } = new();
}

/// <summary>
/// Parsed binary header of the single encrypted vault file.
/// </summary>
public sealed record VaultHeader(
    ushort FormatVersion,
    Argon2ParametersConfig KdfConfig,
    byte[] Salt,
    byte[] KekNonce,
    byte[] WrappedDek,
    byte[] VaultNonce);

/// <summary>
/// Represents an active, unlocked vault in memory. Disposing zeroes the in-memory DEK.
/// </summary>
public sealed class UnlockedVault : IDisposable
{
    private readonly byte[] _dek;
    private bool _disposed;

    public UnlockedVault(VaultDocument document, byte[] dek, VaultHeader header)
    {
        Document = document ?? throw new ArgumentNullException(nameof(document));
        ArgumentNullException.ThrowIfNull(dek);
        if (dek.Length != 32)
        {
            throw new ArgumentException("DEK must be 32 bytes (256 bits).", nameof(dek));
        }

        _dek = new byte[dek.Length];
        Buffer.BlockCopy(dek, 0, _dek, 0, dek.Length);
        Header = header ?? throw new ArgumentNullException(nameof(header));
    }

    public VaultDocument Document { get; set; }
    public VaultHeader Header { get; set; }

    public ReadOnlySpan<byte> GetDekSpan()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _dek;
    }

    public byte[] CopyDek()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _dek.ToArray();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        CryptographicOperations.ZeroMemory(_dek);
        _disposed = true;
    }
}
