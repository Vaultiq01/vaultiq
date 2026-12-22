using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;

namespace PasswordVault.Core.Tests;

public class ImportAuditHistoryTests
{
    private static readonly Argon2ParametersConfig FastTestKdf = new(MemoryKiB: 8192, Iterations: 1, Parallelism: 1);

    [Fact]
    public void CsvImport_ChromeEdgeQuotedFields_ParsesCleanly()
    {
        string csv =
            "name,url,username,password,note\r\n" +
            "GitHub,https://github.com,boomer@example.com,\"My,Pass\"\"123\",\"Line 1\r\nLine 2\"\r\n" +
            ",https://www.bank.se,900101,Pin999,\r\n";

        var importer = new CsvImportService();
        CsvImportResult result = importer.ParseCsv(csv);

        Assert.Equal("Chrome / Edge", result.DetectedFormat);
        Assert.Equal(0, result.SkippedRows);
        Assert.Equal(2, result.Entries.Count);

        Assert.Equal("GitHub", result.Entries[0].Title);
        Assert.Equal("My,Pass\"123", result.Entries[0].Password);
        Assert.Contains("Line 2", result.Entries[0].Notes);
        Assert.Equal("bank.se", result.Entries[1].Title);
    }

    [Fact]
    public void CsvImport_BitwardenWithTotpAndFolder_ParsesCleanly()
    {
        string csv =
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n" +
            "Arbete,0,login,Microsoft,Jobbkonto,,0,https://login.microsoftonline.com,me@corp.se,Strong#123456!,JBSWY3DPEHPK3PXP\n";

        var importer = new CsvImportService();
        CsvImportResult result = importer.ParseCsv(csv);

        Assert.Equal("Bitwarden", result.DetectedFormat);
        var entry = Assert.Single(result.Entries);
        Assert.Equal("Arbete", entry.Category);
        Assert.Equal("JBSWY3DPEHPK3PXP", entry.TotpSecret);
    }

    [Fact]
    public void PasswordAudit_DetectsWeakAndReusedPasswords()
    {
        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry { Title = "A", Password = "123456" },
                new VaultEntry { Title = "B", Password = "SameStrongPassword!99999" },
                new VaultEntry { Title = "C", Password = "SameStrongPassword!99999" },
                new VaultEntry { Title = "D", Password = "UniqueVeryStrong!Pass#2026_XYZ", TotpSecret = "JBSWY3DPEHPK3PXP" }
            ]
        };

        var audit = new PasswordAuditService().Analyze(doc);

        Assert.Equal(4, audit.TotalActiveEntries);
        Assert.Single(audit.WeakEntries);
        Assert.Equal("A", audit.WeakEntries[0].Title);
        Assert.Single(audit.ReusedGroups);
        Assert.Equal(2, audit.ReusedGroups[0].Count);
        Assert.Equal(3, audit.MissingTotpEntries.Count);
    }

    [Fact]
    public void PasswordHistory_PersistsAcrossEncryptionRoundTrip()
    {
        var crypto = new VaultCryptoService();
        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry
                {
                    Title = "Portal",
                    Password = "NewPassword!2",
                    PasswordHistory =
                    [
                        new PasswordHistoryItem { Password = "OldPassword!1", ChangedAtUtc = DateTimeOffset.UtcNow.AddDays(-10) }
                    ]
                }
            ]
        };

        (byte[] bytes, var created) = crypto.CreateNewVault("Master#2026!", doc, FastTestKdf);
        using (created) { }

        using var unlocked = crypto.UnlockWithPassword(bytes, "Master#2026!");
        var entry = Assert.Single(unlocked.Document.Entries);
        var hist = Assert.Single(entry.PasswordHistory);
        Assert.Equal("OldPassword!1", hist.Password);
    }

    [Fact]
    public void CardAndSecureNote_PersistAcrossEncryptionAndMaskingWorks()
    {
        var crypto = new VaultCryptoService();
        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry
                {
                    EntryType = VaultEntryType.Card,
                    Title = "Nordea Visa",
                    CardHolderName = "Eskil Test",
                    CardNumber = "4539 1234 5678 9012",
                    CardExpiry = "08/29",
                    CardCvv = "742",
                    CardPin = "8520",
                    Category = "Bank & ID",
                    IsFavorite = true
                },
                new VaultEntry
                {
                    EntryType = VaultEntryType.SecureNote,
                    Title = "Recovery Seed",
                    Notes = "word1 word2 word3",
                    Category = "Privat"
                }
            ]
        };

        (byte[] bytes, var created) = crypto.CreateNewVault("Master#2026!", doc, FastTestKdf);
        using (created) { }

        using var unlocked = crypto.UnlockWithPassword(bytes, "Master#2026!");
        Assert.Equal(2, unlocked.Document.Entries.Count);

        VaultEntry card = unlocked.Document.Entries[0];
        Assert.Equal(VaultEntryType.Card, card.EntryType);
        Assert.Equal("4539 1234 5678 9012", card.CardNumber);
        Assert.Equal("•••• •••• •••• 9012", card.MaskedCardNumber);
        Assert.Equal("08/29", card.CardExpiry);
        Assert.Equal("742", card.CardCvv);
        Assert.Equal("8520", card.CardPin);

        VaultEntry note = unlocked.Document.Entries[1];
        Assert.Equal(VaultEntryType.SecureNote, note.EntryType);
        Assert.Equal("word1 word2 word3", note.Notes);
    }

    [Fact]
    public void PasswordAudit_IgnoresCardsAndSecureNotes()
    {
        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry
                {
                    EntryType = VaultEntryType.Login,
                    Title = "Strong Login",
                    Password = "UniqueVeryStrong!Pass#2026_XYZ",
                    TotpSecret = "JBSWY3DPEHPK3PXP"
                },
                new VaultEntry
                {
                    EntryType = VaultEntryType.Card,
                    Title = "Visa Card",
                    CardNumber = "4539123456789012",
                    CardCvv = "123"
                },
                new VaultEntry
                {
                    EntryType = VaultEntryType.SecureNote,
                    Title = "Secret Note",
                    Notes = "My secret note"
                }
            ]
        };

        var audit = new PasswordAuditService().Analyze(doc);

        Assert.Equal(1, audit.TotalActiveEntries);
        Assert.Empty(audit.WeakEntries);
        Assert.Empty(audit.ReusedGroups);
        Assert.Empty(audit.MissingTotpEntries);
    }

    [Fact]
    public async Task HibpBreachCheck_UsesFiveCharPrefix_IgnoresZeroPaddingAndNonLogins()
    {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        (string pfx, string sfx) = HibpBreachCheckService.SplitSha1PrefixSuffix("password");
        Assert.Equal("5BAA6", pfx);
        Assert.Equal("1E4C9B93F3F0682250B6CF8331B7EE68FD8", sfx);

        (_, string safeSfx) = HibpBreachCheckService.SplitSha1PrefixSuffix("UltraUnique!Vaultiq#2026$Pass");

        var queriedPrefixes = new List<string>();
        var service = new HibpBreachCheckService((prefix, _) =>
        {
            Assert.Equal(5, prefix.Length);
            queriedPrefixes.Add(prefix);

            if (string.Equals(prefix, "5BAA6", StringComparison.OrdinalIgnoreCase))
            {
                return Task.FromResult(
                    "00000000000000000000000000000000000:0\r\n" +
                    $"{sfx}:9543210\r\n" +
                    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:12\r\n");
            }

            // Simulate Add-Padding zero-count entry for safeSfx — must NOT be flagged!
            return Task.FromResult($"{safeSfx}:0\r\n");
        });

        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry { EntryType = VaultEntryType.Login, Title = "Leaked Account 1", Password = "password" },
                new VaultEntry { EntryType = VaultEntryType.Login, Title = "Leaked Account 2", Password = "password" },
                new VaultEntry { EntryType = VaultEntryType.Login, Title = "Safe Account", Password = "UltraUnique!Vaultiq#2026$Pass" },
                new VaultEntry { EntryType = VaultEntryType.Card, Title = "My Card", Password = "password", CardNumber = "4111222233334444" }
            ]
        };

        BreachCheckReport report = await service.CheckDocumentAsync(doc);

        Assert.Equal(3, report.CheckedLoginCount);
        Assert.Equal(2, report.UniquePrefixesQueried);
        Assert.Equal(2, queriedPrefixes.Count);
        Assert.Equal(2, report.BreachedEntries.Count);
        Assert.All(report.BreachedEntries, f => Assert.Equal(9543210L, f.BreachCount));
    }
}
