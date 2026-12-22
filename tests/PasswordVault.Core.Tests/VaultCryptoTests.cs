using System.Security.Cryptography;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;

namespace PasswordVault.Core.Tests;

public class VaultCryptoTests
{
    private static readonly Argon2ParametersConfig FastTestKdf = new(MemoryKiB: 8192, Iterations: 1, Parallelism: 1);
    private readonly VaultCryptoService _crypto = new();

    [Fact]
    public void CreateAndUnlockWithPassword_PreservesAllEntryFields()
    {
        var created = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        var updated = new DateTimeOffset(2026, 12, 15, 12, 30, 0, TimeSpan.Zero);

        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry
                {
                    Title = "GitHub",
                    Username = "boomer@example.com",
                    Password = "SuperSecret!Password123",
                    Url = "https://github.com",
                    Notes = "Jobbkonto med 2FA",
                    CreatedAtUtc = created,
                    UpdatedAtUtc = updated
                }
            ]
        };

        (byte[] fileBytes, var createdUnlocked) = _crypto.CreateNewVault("MasterPass#2026", doc, FastTestKdf);
        using (createdUnlocked)
        {
            Assert.True(fileBytes.Length > VaultCryptoService.HeaderSizeBytes + VaultCryptoService.TagSizeBytes);
        }

        using var unlocked = _crypto.UnlockWithPassword(fileBytes, "MasterPass#2026");
        Assert.Equal(doc.VaultId, unlocked.Document.VaultId);
        var entry = Assert.Single(unlocked.Document.Entries);
        Assert.Equal("GitHub", entry.Title);
        Assert.Equal("boomer@example.com", entry.Username);
        Assert.Equal("SuperSecret!Password123", entry.Password);
        Assert.Equal("https://github.com", entry.Url);
        Assert.Equal("Jobbkonto med 2FA", entry.Notes);
        Assert.Equal(created, entry.CreatedAtUtc);
        Assert.Equal(updated, entry.UpdatedAtUtc);
    }

    [Fact]
    public void UnlockWithWrongPassword_ThrowsCryptographicException()
    {
        (byte[] fileBytes, var created) = _crypto.CreateNewVault("CorrectHorseBattery", new VaultDocument(), FastTestKdf);
        using (created) { }

        Assert.ThrowsAny<CryptographicException>(() => _crypto.UnlockWithPassword(fileBytes, "WrongPassword"));
    }

    [Fact]
    public void TamperedHeader_FailsAuthentication()
    {
        (byte[] fileBytes, var created) = _crypto.CreateNewVault("MasterPass#2026", new VaultDocument(), FastTestKdf);
        using (created) { }

        // Flip bit in Argon2 iterations (1 -> 3, still valid range) inside the AAD-protected header
        byte[] tampered = fileBytes.ToArray();
        tampered[14] ^= 0x02;

        Assert.ThrowsAny<CryptographicException>(() => _crypto.UnlockWithPassword(tampered, "MasterPass#2026"));

        // Also test tampering with the salt byte (still valid KDF config, fails GCM tag / AAD)
        byte[] tamperedSalt = fileBytes.ToArray();
        tamperedSalt[22] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() => _crypto.UnlockWithPassword(tamperedSalt, "MasterPass#2026"));
    }

    [Fact]
    public void TamperedCiphertext_FailsAuthentication()
    {
        (byte[] fileBytes, var created) = _crypto.CreateNewVault("MasterPass#2026", new VaultDocument(), FastTestKdf);
        using (created) { }

        byte[] tampered = fileBytes.ToArray();
        tampered[^1] ^= 0xFF;

        Assert.ThrowsAny<CryptographicException>(() => _crypto.UnlockWithPassword(tampered, "MasterPass#2026"));
    }

    [Fact]
    public void UnlockWithDek_AndSaveVault_GeneratesFreshNonce()
    {
        (byte[] fileBytes, var unlocked) = _crypto.CreateNewVault("MasterPass#2026", new VaultDocument(), FastTestKdf);
        byte[] dekCopy = unlocked.CopyDek();
        byte[] firstNonce = unlocked.Header.VaultNonce.ToArray();
        unlocked.Dispose();

        using var biometricUnlocked = _crypto.UnlockWithDek(fileBytes, dekCopy);
        biometricUnlocked.Document.Entries.Add(new VaultEntry { Title = "BankID-kod", Password = "999" });

        byte[] resavedBytes = _crypto.SaveVault(biometricUnlocked);
        Assert.NotEqual(firstNonce, biometricUnlocked.Header.VaultNonce);

        using var passwordUnlocked = _crypto.UnlockWithPassword(resavedBytes, "MasterPass#2026");
        Assert.Single(passwordUnlocked.Document.Entries);
        Assert.Equal("BankID-kod", passwordUnlocked.Document.Entries[0].Title);
    }

    [Fact]
    public void ChangeMasterPassword_OldFails_NewSucceeds()
    {
        var doc = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Gmail", Username = "u", Password = "p" }]
        };

        (byte[] fileBytes, var unlocked) = _crypto.CreateNewVault("OldPassword123", doc, FastTestKdf);
        byte[] rotatedBytes;
        using (unlocked)
        {
            rotatedBytes = _crypto.ChangeMasterPassword(unlocked, "NewStrongPassword!99", FastTestKdf);
        }

        Assert.ThrowsAny<CryptographicException>(() => _crypto.UnlockWithPassword(rotatedBytes, "OldPassword123"));

        using var reopened = _crypto.UnlockWithPassword(rotatedBytes, "NewStrongPassword!99");
        Assert.Equal("Gmail", Assert.Single(reopened.Document.Entries).Title);
    }
}
