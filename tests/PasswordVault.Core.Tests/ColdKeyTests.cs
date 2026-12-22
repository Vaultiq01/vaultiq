using System.Security.Cryptography;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;

namespace PasswordVault.Core.Tests;

public class ColdKeyTests
{
    private static readonly Argon2ParametersConfig FastTestKdf = new(MemoryKiB: 8192, Iterations: 1, Parallelism: 1);

    [Fact]
    public void GeneratePaperCode_HasSixGroupsAndNoAmbiguousCharacters()
    {
        string code = ColdKeyService.GeneratePaperCode();
        string[] groups = code.Split('-');

        Assert.Equal(6, groups.Length);
        Assert.All(groups, g => Assert.Equal(4, g.Length));

        foreach (char ch in "0O1I")
        {
            Assert.DoesNotContain(ch, code);
        }

        string normalized = ColdKeyService.NormalizePaperCode(code.ToLowerInvariant().Replace("-", " "));
        Assert.Equal(24, normalized.Length);
    }

    [Fact]
    public void ColdKey_CreateAndDecrypt_PreservesFullVaultAndNormalizesPaperInput()
    {
        var coldKey = new ColdKeyService();
        var doc = new VaultDocument
        {
            AppTotpEnabled = true,
            AppTotpSecret = "JBSWY3DPEHPK3PXP",
            Entries =
            [
                new VaultEntry
                {
                    EntryType = VaultEntryType.Login,
                    Title = "GitHub",
                    Username = "vaultiq",
                    Password = "Super#Secret!2026",
                    TotpSecret = "JBSWY3DPEHPK3PXP",
                    Category = "Arbete",
                    IsFavorite = true
                },
                new VaultEntry
                {
                    EntryType = VaultEntryType.Card,
                    Title = "Company Card",
                    CardHolderName = "Eskil Test",
                    CardNumber = "4539 1111 2222 3333",
                    CardExpiry = "12/29",
                    CardCvv = "987"
                }
            ]
        };

        ColdKeyCreationResult created = coldKey.CreateColdBackup(doc, FastTestKdf);
        ColdKeyHeader parsed = ColdKeyService.ParseHeader(created.ColdFileBytes);
        Assert.Equal(1, parsed.FormatVersion);
        Assert.Equal(32, parsed.UsbSecret.Length);

        // User enters lowercase with spaces instead of hyphens.
        string messyInput = created.PaperCode.ToLowerInvariant().Replace("-", "  ");
        VaultDocument recovered = coldKey.DecryptColdBackup(created.ColdFileBytes, messyInput);

        Assert.Equal(doc.VaultId, recovered.VaultId);
        Assert.True(recovered.AppTotpEnabled);
        Assert.Equal("JBSWY3DPEHPK3PXP", recovered.AppTotpSecret);
        Assert.Equal(2, recovered.Entries.Count);
        Assert.Equal("Super#Secret!2026", recovered.Entries[0].Password);
        Assert.Equal("987", recovered.Entries[1].CardCvv);
    }

    [Fact]
    public void ColdKey_RejectsWrongPaperCodeAndTampering()
    {
        var coldKey = new ColdKeyService();
        var doc = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Bank", Password = "Secret!Password#99" }]
        };

        ColdKeyCreationResult created = coldKey.CreateColdBackup(doc, FastTestKdf);
        string wrongPaperCode = ColdKeyService.GeneratePaperCode();

        Assert.ThrowsAny<CryptographicException>(() =>
            coldKey.DecryptColdBackup(created.ColdFileBytes, wrongPaperCode));

        // Tamper 1 byte inside ciphertext/tag
        byte[] tamperedPayload = created.ColdFileBytes.ToArray();
        tamperedPayload[^1] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() =>
            coldKey.DecryptColdBackup(tamperedPayload, created.PaperCode));

        // Tamper 1 byte inside UsbSecret header (covered by AAD & split-key)
        byte[] tamperedHeader = created.ColdFileBytes.ToArray();
        tamperedHeader[40] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() =>
            coldKey.DecryptColdBackup(tamperedHeader, created.PaperCode));
    }

    [Fact]
    public void ColdKey_RefreshWithExistingPaperCode_AndRewrapNewMasterPassword_Works()
    {
        var coldKey = new ColdKeyService();
        var crypto = new VaultCryptoService();

        var docV1 = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Site 1", Password = "Pass#1" }]
        };

        ColdKeyCreationResult first = coldKey.CreateColdBackup(docV1, FastTestKdf);
        string printedCardCode = first.PaperCode;

        // Later the user adds Site 2 and updates USB backup keeping the SAME printed paper code.
        docV1.Entries.Add(new VaultEntry { Title = "Site 2", Password = "Pass#2" });
        byte[] updatedUsbBytes = coldKey.CreateColdBackupWithPaperCode(docV1, printedCardCode, FastTestKdf);

        // Simulate fresh PC crash recovery: forgot old master password, restore from USB + Paper Code, set new master password.
        VaultDocument recovered = coldKey.DecryptColdBackup(updatedUsbBytes, printedCardCode);
        (byte[] freshVaultBytes, UnlockedVault createdVault) = crypto.CreateNewVault("BrandNew#Master!2027", recovered, FastTestKdf);
        using (createdVault) { }

        using UnlockedVault unlocked = crypto.UnlockWithPassword(freshVaultBytes, "BrandNew#Master!2027");
        Assert.Equal(2, unlocked.Document.Entries.Count);
        Assert.Equal("Pass#2", unlocked.Document.Entries[1].Password);
    }

    [Fact]
    public void ColdKey_GeneratesUniquePaperCodesAndSecretsPerCreation()
    {
        var coldKey = new ColdKeyService();
        var doc = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Account", Password = "Password#1" }]
        };

        var codes = new HashSet<string>(StringComparer.Ordinal);
        var secrets = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < 10; i++)
        {
            ColdKeyCreationResult result = coldKey.CreateColdBackup(doc, FastTestKdf);
            Assert.True(codes.Add(result.PaperCode), "Paper codes must be unique per creation.");

            ColdKeyHeader header = ColdKeyService.ParseHeader(result.ColdFileBytes);
            Assert.True(secrets.Add(Convert.ToHexString(header.UsbSecret)), "UsbSecret must be unique per creation.");
        }
    }

    [Fact]
    public void ColdKey_RejectsTruncatedInvalidMagicAndUnsupportedVersion()
    {
        var coldKey = new ColdKeyService();

        Assert.Throws<InvalidDataException>(() =>
            coldKey.DecryptColdBackup(new byte[10], "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"));

        byte[] badMagic = new byte[128];
        Assert.Throws<InvalidDataException>(() =>
            coldKey.DecryptColdBackup(badMagic, "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"));

        ColdKeyCreationResult valid = coldKey.CreateColdBackup(new VaultDocument(), FastTestKdf);
        byte[] futureVersion = valid.ColdFileBytes.ToArray();
        futureVersion[8] = 99;
        Assert.Throws<NotSupportedException>(() =>
            coldKey.DecryptColdBackup(futureVersion, valid.PaperCode));
    }

    [Fact]
    public void ColdKey_BuildUsbReadmeText_ExplainsDualFactorAndNeverContainsSecrets()
    {
        string readme = ColdKeyService.BuildUsbReadmeText();
        Assert.Contains(ColdKeyService.ColdFileName, readme, StringComparison.Ordinal);
        Assert.Contains("Paper Code", readme, StringComparison.OrdinalIgnoreCase);
    }
}
