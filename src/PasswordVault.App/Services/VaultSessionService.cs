using System.Security.Cryptography;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;
using PasswordVault.Core.Storage;
using PasswordVault.Core.Sync;

namespace PasswordVault.App.Services;

public enum VaultUnlockResult
{
    Unlocked = 0,
    RequiresGoogleAuthenticator = 1,
    CancelledOrUnavailable = 2
}

/// <summary>
/// Coordinates the active vault lifecycle, file persistence, biometric wrapping, Google Authenticator 2FA gate, and thread-safe updates.
/// </summary>
public sealed class VaultSessionService
{
    private const int MaxAppTotpAttempts = 5;

    private readonly VaultCryptoService _crypto = new();
    private readonly ColdKeyService _coldKey = new();
    private readonly VaultFileService _fileService = new();
    private readonly TotpService _totp = new();
    private readonly IBiometricVaultService _biometrics;
    private readonly SemaphoreSlim _stateLock = new(1, 1);

    private UnlockedVault? _unlockedVault;
    private UnlockedVault? _pendingTotpVault;
    private int _pendingTotpAttempts;

    public VaultSessionService(IBiometricVaultService biometrics)
    {
        _biometrics = biometrics;
        VaultFilePath = Path.Combine(FileSystem.AppDataDirectory, "vault.pvalv");
    }

    public string VaultFilePath { get; }
    public string BackupFilePath => VaultFilePath + ".bak";
    public bool VaultExists => File.Exists(VaultFilePath);
    public bool HasBackupFile => File.Exists(BackupFilePath);
    public bool IsUnlocked => _unlockedVault is not null;
    public bool IsAwaitingAppTotp => _pendingTotpVault is not null;
    public bool IsAppTotpEnabled => _unlockedVault?.Document.AppTotpEnabled ?? false;
    public int RemainingRecoveryCodesCount => _unlockedVault?.Document.AppTotpRecoveryCodeHashes.Count ?? 0;

    public event Action? VaultStateChanged;

    public VaultDocument? GetDocumentSnapshot()
    {
        return _unlockedVault?.Document.Clone();
    }

    public IReadOnlyList<VaultEntry> GetActiveEntries(
        string? searchFilter = null,
        string? categoryFilter = null,
        bool favoritesOnly = false,
        VaultEntryType? entryTypeFilter = null)
    {
        if (_unlockedVault is null)
        {
            return [];
        }

        IEnumerable<VaultEntry> query = _unlockedVault.Document.Entries
            .Where(e => !e.IsDeleted);

        if (entryTypeFilter.HasValue)
        {
            query = query.Where(e => e.EntryType == entryTypeFilter.Value);
        }

        if (favoritesOnly)
        {
            query = query.Where(e => e.IsFavorite);
        }

        if (!string.IsNullOrWhiteSpace(categoryFilter))
        {
            query = query.Where(e => string.Equals(e.Category.Trim(), categoryFilter.Trim(), StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(searchFilter))
        {
            string term = searchFilter.Trim();
            query = query.Where(e =>
                e.Title.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Username.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.CardHolderName.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.MaskedCardNumber.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Url.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Notes.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Category.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                e.Tags.Any(t => t.Contains(term, StringComparison.OrdinalIgnoreCase)));
        }

        return query
            .OrderByDescending(e => e.IsFavorite)
            .ThenByDescending(e => e.UpdatedAtUtc)
            .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase)
            .Select(e => e.Clone())
            .ToList();
    }

    public IReadOnlyList<VaultEntry> GetDeletedEntries()
    {
        if (_unlockedVault is null)
        {
            return [];
        }

        return _unlockedVault.Document.Entries
            .Where(e => e.IsDeleted)
            .OrderByDescending(e => e.DeletedAtUtc)
            .Select(e => e.Clone())
            .ToList();
    }

    public async Task RestoreEntryAsync(Guid id)
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            VaultEntry? existing = _unlockedVault.Document.Entries.FirstOrDefault(e => e.Id == id && e.IsDeleted);
            if (existing is null) return;

            existing.DeletedAtUtc = null;
            existing.UpdatedAtUtc = DateTimeOffset.UtcNow;
            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task PurgeEntryPermanentlyAsync(Guid id)
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            int removed = _unlockedVault.Document.Entries.RemoveAll(e => e.Id == id && e.IsDeleted);
            if (removed > 0)
            {
                await PersistLockedAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task EmptyTrashAsync()
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            int removed = _unlockedVault.Document.Entries.RemoveAll(e => e.IsDeleted);
            if (removed > 0)
            {
                await PersistLockedAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public IReadOnlyList<string> GetCategories()
    {
        if (_unlockedVault is null)
        {
            return [];
        }

        return _unlockedVault.Document.Entries
            .Where(e => !e.IsDeleted && !string.IsNullOrWhiteSpace(e.Category))
            .Select(e => e.Category.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(c => c, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public VaultEntry? GetEntryById(Guid id)
    {
        return _unlockedVault?.Document.Entries.FirstOrDefault(e => e.Id == id && !e.IsDeleted)?.Clone();
    }

    public async Task CreateVaultAsync(string masterPassword, bool enableBiometrics = false)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            (byte[] fileBytes, UnlockedVault unlocked) = await Task.Run(() =>
                _crypto.CreateNewVault(masterPassword)).ConfigureAwait(false);

            await _fileService.SaveAtomicallyAsync(VaultFilePath, fileBytes).ConfigureAwait(false);

            _unlockedVault?.Dispose();
            _unlockedVault = unlocked;
            await _biometrics.ClearEnrollmentAsync().ConfigureAwait(false);

            if (enableBiometrics && await _biometrics.IsAvailableAsync().ConfigureAwait(false))
            {
                byte[] dek = unlocked.CopyDek();
                try
                {
                    await _biometrics.EnrollDekAsync(dek, $"Aktivera {_biometrics.ProviderDisplayName} för valvet")
                        .ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dek);
                }
            }
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task<VaultUnlockResult> UnlockWithPasswordAsync(string masterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);
        if (!VaultExists)
        {
            throw new FileNotFoundException("Ingen valvfil hittades.", VaultFilePath);
        }

        VaultUnlockResult result;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            byte[] fileBytes = await _fileService.ReadAllBytesAsync(VaultFilePath).ConfigureAwait(false);
            UnlockedVault unlocked = await Task.Run(() =>
                _crypto.UnlockWithPassword(fileBytes, masterPassword)).ConfigureAwait(false);

            result = CompleteOrStageUnlockLocked(unlocked);
        }
        finally
        {
            _stateLock.Release();
        }

        if (result == VaultUnlockResult.Unlocked)
        {
            VaultStateChanged?.Invoke();
        }

        return result;
    }

    public async Task<VaultUnlockResult> UnlockWithBiometricsAsync()
    {
        if (!VaultExists)
        {
            return VaultUnlockResult.CancelledOrUnavailable;
        }

        byte[]? dek = await _biometrics.UnlockDekAsync($"Lås upp valvet med {_biometrics.ProviderDisplayName}")
            .ConfigureAwait(false);
        if (dek is null)
        {
            return VaultUnlockResult.CancelledOrUnavailable;
        }

        VaultUnlockResult result;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            byte[] fileBytes = await _fileService.ReadAllBytesAsync(VaultFilePath).ConfigureAwait(false);
            UnlockedVault unlocked = await Task.Run(() =>
                _crypto.UnlockWithDek(fileBytes, dek)).ConfigureAwait(false);

            result = CompleteOrStageUnlockLocked(unlocked);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            _stateLock.Release();
        }

        if (result == VaultUnlockResult.Unlocked)
        {
            VaultStateChanged?.Invoke();
        }

        return result;
    }

    public async Task<bool> VerifyAppTotpChallengeAsync(string codeOrRecoveryCode)
    {
        if (string.IsNullOrWhiteSpace(codeOrRecoveryCode))
        {
            return false;
        }

        bool verified = false;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_pendingTotpVault is null)
            {
                throw new InvalidOperationException("Ingen pågående Google Authenticator-verifiering.");
            }

            if (_totp.VerifyCode(_pendingTotpVault.Document.AppTotpSecret, codeOrRecoveryCode))
            {
                _unlockedVault?.Dispose();
                _unlockedVault = _pendingTotpVault;
                _pendingTotpVault = null;
                _pendingTotpAttempts = 0;
                verified = true;
            }
            else
            {
                string inputHash = TotpService.HashRecoveryCode(codeOrRecoveryCode);
                int matchIndex = _pendingTotpVault.Document.AppTotpRecoveryCodeHashes
                    .FindIndex(h => string.Equals(h, inputHash, StringComparison.OrdinalIgnoreCase));

                if (matchIndex >= 0)
                {
                    _pendingTotpVault.Document.AppTotpRecoveryCodeHashes.RemoveAt(matchIndex);
                    _pendingTotpVault.Document.AppTotpUpdatedAtUtc = DateTimeOffset.UtcNow;
                    _unlockedVault?.Dispose();
                    _unlockedVault = _pendingTotpVault;
                    _pendingTotpVault = null;
                    _pendingTotpAttempts = 0;
                    await PersistLockedAsync().ConfigureAwait(false);
                    verified = true;
                }
                else
                {
                    _pendingTotpAttempts++;
                    if (_pendingTotpAttempts >= MaxAppTotpAttempts)
                    {
                        _pendingTotpVault.Dispose();
                        _pendingTotpVault = null;
                        _pendingTotpAttempts = 0;
                        throw new UnauthorizedAccessException("För många felaktiga koder. Logga in igen.");
                    }
                }
            }
        }
        finally
        {
            _stateLock.Release();
        }

        if (verified)
        {
            VaultStateChanged?.Invoke();
        }

        return verified;
    }

    public void CancelPendingAppTotp()
    {
        _stateLock.Wait();
        try
        {
            _pendingTotpVault?.Dispose();
            _pendingTotpVault = null;
            _pendingTotpAttempts = 0;
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task EnableAppTotpAsync(string base32Secret, IReadOnlyList<string> recoveryCodes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(base32Secret);
        ArgumentNullException.ThrowIfNull(recoveryCodes);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet måste vara upplåst.");
            }

            _unlockedVault.Document.AppTotpEnabled = true;
            _unlockedVault.Document.AppTotpSecret = TotpService.NormalizeBase32(base32Secret);
            _unlockedVault.Document.AppTotpRecoveryCodeHashes = recoveryCodes
                .Select(TotpService.HashRecoveryCode)
                .ToList();
            _unlockedVault.Document.AppTotpUpdatedAtUtc = DateTimeOffset.UtcNow;

            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task DisableAppTotpAsync()
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet måste vara upplåst.");
            }

            _unlockedVault.Document.AppTotpEnabled = false;
            _unlockedVault.Document.AppTotpSecret = string.Empty;
            _unlockedVault.Document.AppTotpRecoveryCodeHashes = [];
            _unlockedVault.Document.AppTotpUpdatedAtUtc = DateTimeOffset.UtcNow;

            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    private VaultUnlockResult CompleteOrStageUnlockLocked(UnlockedVault unlocked)
    {
        if (unlocked.Document.AppTotpEnabled && !string.IsNullOrWhiteSpace(unlocked.Document.AppTotpSecret))
        {
            _pendingTotpVault?.Dispose();
            _pendingTotpVault = unlocked;
            _pendingTotpAttempts = 0;
            return VaultUnlockResult.RequiresGoogleAuthenticator;
        }

        _pendingTotpVault?.Dispose();
        _pendingTotpVault = null;
        _pendingTotpAttempts = 0;
        _unlockedVault?.Dispose();
        _unlockedVault = unlocked;
        return VaultUnlockResult.Unlocked;
    }

    public async Task EnableBiometricsAsync()
    {
        if (_unlockedVault is null)
        {
            throw new InvalidOperationException("Valvet måste vara upplåst.");
        }

        byte[] dek = _unlockedVault.CopyDek();
        try
        {
            await _biometrics.EnrollDekAsync(dek, $"Aktivera {_biometrics.ProviderDisplayName} för valvet")
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    public async Task DisableBiometricsAsync()
    {
        await _biometrics.ClearEnrollmentAsync().ConfigureAwait(false);
    }

    public async Task ChangeMasterPasswordAsync(string newMasterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(newMasterPassword);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            byte[] updatedBytes = await Task.Run(() =>
                _crypto.ChangeMasterPassword(_unlockedVault, newMasterPassword)).ConfigureAwait(false);

            await _fileService.SaveAtomicallyAsync(VaultFilePath, updatedBytes).ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public async Task UpsertEntryAsync(VaultEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            int idx = _unlockedVault.Document.Entries.FindIndex(e => e.Id == entry.Id);
            VaultEntry toStore = entry.Clone();
            toStore.DeletedAtUtc = null;
            toStore.UpdatedAtUtc = now;

            if (idx >= 0)
            {
                VaultEntry existing = _unlockedVault.Document.Entries[idx];
                toStore.CreatedAtUtc = existing.CreatedAtUtc;

                var history = existing.PasswordHistory.Select(h => h.Clone()).ToList();
                if (!string.IsNullOrEmpty(existing.Password) &&
                    !string.Equals(existing.Password, toStore.Password, StringComparison.Ordinal))
                {
                    history.Insert(0, new PasswordHistoryItem
                    {
                        Password = existing.Password,
                        ChangedAtUtc = now
                    });
                    if (history.Count > 10)
                    {
                        history.RemoveRange(10, history.Count - 10);
                    }
                }
                toStore.PasswordHistory = history;

                _unlockedVault.Document.Entries[idx] = toStore;
            }
            else
            {
                if (toStore.Id == Guid.Empty)
                {
                    toStore.Id = Guid.NewGuid();
                }
                toStore.CreatedAtUtc = now;
                _unlockedVault.Document.Entries.Add(toStore);
            }

            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task<int> ImportEntriesAsync(IEnumerable<VaultEntry> importedEntries)
    {
        ArgumentNullException.ThrowIfNull(importedEntries);

        int added = 0;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (VaultEntry item in importedEntries)
            {
                VaultEntry clone = item.Clone();
                clone.Id = Guid.NewGuid();
                clone.CreatedAtUtc = now;
                clone.UpdatedAtUtc = now;
                clone.DeletedAtUtc = null;
                _unlockedVault.Document.Entries.Add(clone);
                added++;
            }

            if (added > 0)
            {
                await PersistLockedAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            _stateLock.Release();
        }

        if (added > 0)
        {
            VaultStateChanged?.Invoke();
        }

        return added;
    }

    public async Task ExportEncryptedBackupAsync(string destinationPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationPath);
        if (!VaultExists)
        {
            throw new FileNotFoundException("Ingen valvfil hittades att säkerhetskopiera.", VaultFilePath);
        }

        byte[] encryptedBytes = await _fileService.ReadAllBytesAsync(VaultFilePath).ConfigureAwait(false);
        await _fileService.SaveAtomicallyAsync(destinationPath, encryptedBytes).ConfigureAwait(false);
    }

    public async Task RestoreFromEncryptedBackupFileAsync(string sourcePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        byte[] encryptedBytes = await _fileService.ReadAllBytesAsync(sourcePath).ConfigureAwait(false);
        await ImportProvisionedVaultBytesAsync(encryptedBytes).ConfigureAwait(false);
    }

    public async Task RestoreFromAutoBackupAsync()
    {
        if (!HasBackupFile)
        {
            throw new FileNotFoundException("Ingen automatisk säkerhetskopia (.bak) hittades.", BackupFilePath);
        }

        byte[] backupBytes = await _fileService.ReadAllBytesAsync(BackupFilePath).ConfigureAwait(false);
        await ImportProvisionedVaultBytesAsync(backupBytes).ConfigureAwait(false);
    }

    public async Task<ColdKeyCreationResult> CreateColdKeyBundleAsync(string? existingPaperCode = null)
    {
        VaultDocument? snapshot;
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet måste vara upplåst.");
            }
            snapshot = _unlockedVault.Document.Clone();
        }
        finally
        {
            _stateLock.Release();
        }

        return await Task.Run(() =>
        {
            if (!string.IsNullOrWhiteSpace(existingPaperCode))
            {
                string trimmed = existingPaperCode.Trim();
                byte[] bytes = _coldKey.CreateColdBackupWithPaperCode(snapshot, trimmed);
                return new ColdKeyCreationResult(bytes, trimmed.ToUpperInvariant());
            }

            return _coldKey.CreateColdBackup(snapshot);
        }).ConfigureAwait(false);
    }

    public async Task<(string ColdFilePath, string PaperCode)> WriteColdKeyToDirectoryAsync(
        string baseDirectory,
        string? existingPaperCode = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(baseDirectory);

        ColdKeyCreationResult bundle = await CreateColdKeyBundleAsync(existingPaperCode).ConfigureAwait(false);

        string targetFolder = Path.GetFileName(baseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
            .Equals(ColdKeyService.ColdFolderName, StringComparison.OrdinalIgnoreCase)
            ? baseDirectory
            : Path.Combine(baseDirectory, ColdKeyService.ColdFolderName);

        Directory.CreateDirectory(targetFolder);

        string coldFilePath = Path.Combine(targetFolder, ColdKeyService.ColdFileName);
        await _fileService.SaveAtomicallyAsync(coldFilePath, bundle.ColdFileBytes).ConfigureAwait(false);

        string readmePath = Path.Combine(targetFolder, ColdKeyService.ColdReadmeFileName);
        await File.WriteAllTextAsync(readmePath, ColdKeyService.BuildUsbReadmeText()).ConfigureAwait(false);

        return (coldFilePath, bundle.PaperCode);
    }

    public async Task RestoreFromColdKeyAsync(
        string coldFilePath,
        string paperCode,
        string newMasterPassword,
        bool enableBiometrics = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(coldFilePath);
        byte[] coldBytes = await _fileService.ReadAllBytesAsync(coldFilePath).ConfigureAwait(false);
        await RestoreFromColdKeyBytesAsync(coldBytes, paperCode, newMasterPassword, enableBiometrics).ConfigureAwait(false);
    }

    public async Task RestoreFromColdKeyBytesAsync(
        byte[] coldBytes,
        string paperCode,
        string newMasterPassword,
        bool enableBiometrics = false)
    {
        ArgumentNullException.ThrowIfNull(coldBytes);
        ArgumentException.ThrowIfNullOrWhiteSpace(paperCode);
        ArgumentException.ThrowIfNullOrEmpty(newMasterPassword);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            (byte[] vaultBytes, UnlockedVault unlocked) = await Task.Run(() =>
            {
                VaultDocument recovered = _coldKey.DecryptColdBackup(coldBytes, paperCode);
                return _crypto.CreateNewVault(newMasterPassword, recovered);
            }).ConfigureAwait(false);

            await _fileService.SaveAtomicallyAsync(VaultFilePath, vaultBytes).ConfigureAwait(false);

            _pendingTotpVault?.Dispose();
            _pendingTotpVault = null;
            _pendingTotpAttempts = 0;
            _unlockedVault?.Dispose();
            _unlockedVault = unlocked;

            await _biometrics.ClearEnrollmentAsync().ConfigureAwait(false);

            if (enableBiometrics && await _biometrics.IsAvailableAsync().ConfigureAwait(false))
            {
                byte[] dek = unlocked.CopyDek();
                try
                {
                    await _biometrics.EnrollDekAsync(dek, $"Aktivera {_biometrics.ProviderDisplayName} för valvet")
                        .ConfigureAwait(false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dek);
                }
            }
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public static IReadOnlyList<(string DriveRoot, string Label, string? ExistingColdFilePath)> GetRemovableUsbDrives()
    {
        var list = new List<(string, string, string?)>();
        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Removable || !drive.IsReady)
                {
                    continue;
                }

                string root = drive.RootDirectory.FullName;
                string label = string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "USB-minne" : drive.VolumeLabel.Trim();
                string candidate = Path.Combine(root, ColdKeyService.ColdFolderName, ColdKeyService.ColdFileName);
                string candidateRoot = Path.Combine(root, ColdKeyService.ColdFileName);
                string? existing = File.Exists(candidate)
                    ? candidate
                    : (File.Exists(candidateRoot) ? candidateRoot : null);

                list.Add((root, label, existing));
            }
        }
        catch
        {
            // Ignore drive enumeration failures on restricted sandboxes.
        }
        return list;
    }

    public async Task DeleteEntryAsync(Guid id)
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            VaultEntry? existing = _unlockedVault.Document.Entries.FirstOrDefault(e => e.Id == id);
            if (existing is null)
            {
                return;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            existing.DeletedAtUtc = now;
            existing.UpdatedAtUtc = now;

            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task ApplyMergedDocumentAsync(VaultDocument merged)
    {
        ArgumentNullException.ThrowIfNull(merged);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst.");
            }

            _unlockedVault.Document = merged.Clone();
            await PersistLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task ImportProvisionedVaultBytesAsync(byte[] encryptedVaultBytes)
    {
        ArgumentNullException.ThrowIfNull(encryptedVaultBytes);
        // Validate header before writing to disk.
        VaultCryptoService.ParseHeader(encryptedVaultBytes);

        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            _unlockedVault?.Dispose();
            _unlockedVault = null;
            await _biometrics.ClearEnrollmentAsync().ConfigureAwait(false);
            await _fileService.SaveAtomicallyAsync(VaultFilePath, encryptedVaultBytes).ConfigureAwait(false);
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    public async Task<WifiSyncService.VaultHostState> GetSyncHostStateAsync()
    {
        await _stateLock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!VaultExists)
            {
                return new WifiSyncService.VaultHostState(false, null, null, null);
            }

            if (_unlockedVault is null)
            {
                throw new InvalidOperationException("Valvet är låst — lås upp valvet innan du synkar över Wi-Fi.");
            }

            byte[] rawBytes = await _fileService.ReadAllBytesAsync(VaultFilePath).ConfigureAwait(false);
            return new WifiSyncService.VaultHostState(
                HasVault: true,
                VaultId: _unlockedVault.Document.VaultId,
                UnlockedDocument: _unlockedVault.Document.Clone(),
                EncryptedVaultFileBytes: rawBytes);
        }
        finally
        {
            _stateLock.Release();
        }
    }

    public (int ActiveCount, int DeletedCount) GetCounts()
    {
        if (_unlockedVault is null) return (0, 0);
        int active = _unlockedVault.Document.Entries.Count(e => !e.IsDeleted);
        int deleted = _unlockedVault.Document.Entries.Count(e => e.IsDeleted);
        return (active, deleted);
    }

    public void Lock()
    {
        _stateLock.Wait();
        try
        {
            _pendingTotpVault?.Dispose();
            _pendingTotpVault = null;
            _pendingTotpAttempts = 0;
            _unlockedVault?.Dispose();
            _unlockedVault = null;
        }
        finally
        {
            _stateLock.Release();
        }

        VaultStateChanged?.Invoke();
    }

    private async Task PersistLockedAsync()
    {
        if (_unlockedVault is null)
        {
            return;
        }

        byte[] encryptedBytes = _crypto.SaveVault(_unlockedVault);
        await _fileService.SaveAtomicallyAsync(VaultFilePath, encryptedBytes).ConfigureAwait(false);
    }
}
