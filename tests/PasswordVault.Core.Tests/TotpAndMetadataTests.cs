using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;
using PasswordVault.Core.Sync;

namespace PasswordVault.Core.Tests;

public class TotpAndMetadataTests
{
    // RFC 6238 Appendix B test secret "12345678901234567890" in Base32
    private const string RfcSha1SecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    private static readonly Argon2ParametersConfig FastTestKdf = new(MemoryKiB: 8192, Iterations: 1, Parallelism: 1);

    [Theory]
    [InlineData(59L, "94287082")]
    [InlineData(1111111109L, "07081804")]
    [InlineData(1111111111L, "14050471")]
    [InlineData(1234567890L, "89005924")]
    [InlineData(2000000000L, "69279037")]
    public void GenerateCode_MatchesRfc6238Sha1Vectors(long unixSeconds, string expected8Digits)
    {
        var totp = new TotpService();
        var utc = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);

        TotpCodeResult result = totp.GenerateCode(RfcSha1SecretBase32, utc, digits: 8, periodSeconds: 30, algorithm: "SHA1");

        Assert.Equal(expected8Digits, result.Code);
    }

    [Fact]
    public void ParseInput_GoogleAuthenticatorOtpAuthUri_ExtractsAllFields()
    {
        var totp = new TotpService();
        string uri = "otpauth://totp/Google:boomer%40gmail.com?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=Google&algorithm=SHA256&digits=6&period=30";
        Assert.Equal("JBSWY3DPEHPK3PXP", totp.ParseInput(uri).NormalizedBase32Secret);

        // Test standard unencoded secret too
        string cleanUri = "otpauth://totp/Google:boomer%40gmail.com?secret=jbswy3dpehpk3pxp&issuer=Google&algorithm=SHA256&digits=6&period=30";
        ParsedTotpConfig parsed = totp.ParseInput(cleanUri);

        Assert.Equal("JBSWY3DPEHPK3PXP", parsed.NormalizedBase32Secret);
        Assert.Equal("Google", parsed.Issuer);
        Assert.Equal("boomer@gmail.com", parsed.Account);
        Assert.Equal("SHA256", parsed.Algorithm);
        Assert.Equal(6, parsed.Digits);
        Assert.Equal(30, parsed.PeriodSeconds);

        string rebuilt = totp.BuildOtpAuthUri("Google", "boomer@gmail.com", parsed.NormalizedBase32Secret, 6, 30, "SHA256");
        ParsedTotpConfig reparsed = totp.ParseInput(rebuilt);
        Assert.Equal(parsed.NormalizedBase32Secret, reparsed.NormalizedBase32Secret);
        Assert.Equal("SHA256", reparsed.Algorithm);
    }

    [Fact]
    public void GenerateCode_CalculatesRemainingSecondsCorrectly()
    {
        var totp = new TotpService();
        var utc = DateTimeOffset.FromUnixTimeSeconds(1234567890L); // 1234567890 % 30 == 0 -> 30s remaining
        TotpCodeResult result = totp.GenerateCode("JBSWY3DPEHPK3PXP", utc);

        Assert.Equal(6, result.Code.Length);
        Assert.Equal(30, result.SecondsRemaining);
        Assert.Contains(" ", result.FormattedCode);

        var later = DateTimeOffset.FromUnixTimeSeconds(1234567902L); // +12s -> 18s remaining
        TotpCodeResult laterResult = totp.GenerateCode("JBSWY3DPEHPK3PXP", later);
        Assert.Equal(18, laterResult.SecondsRemaining);
        Assert.Equal(result.Code, laterResult.Code);
    }

    [Fact]
    public void VaultRoundTripAndMerge_PreservesCategoryTagsFavoriteAndTotp()
    {
        var crypto = new VaultCryptoService();
        var doc = new VaultDocument
        {
            Entries =
            [
                new VaultEntry
                {
                    Title = "Google",
                    Username = "user@gmail.com",
                    Password = "pw",
                    Category = "Privat",
                    Tags = ["e-post", "viktig"],
                    IsFavorite = true,
                    TotpSecret = "JBSWY3DPEHPK3PXP",
                    TotpDigits = 6,
                    TotpPeriodSeconds = 30,
                    TotpAlgorithm = "SHA1"
                }
            ]
        };

        (byte[] bytes, var created) = crypto.CreateNewVault("StrongMaster#99", doc, FastTestKdf);
        using (created) { }

        using var unlocked = crypto.UnlockWithPassword(bytes, "StrongMaster#99");
        var entry = Assert.Single(unlocked.Document.Entries);
        Assert.Equal("Privat", entry.Category);
        Assert.Equal(["e-post", "viktig"], entry.Tags);
        Assert.True(entry.IsFavorite);
        Assert.Equal("JBSWY3DPEHPK3PXP", entry.TotpSecret);

        var merge = new VaultMergeService().Merge(new VaultDocument { VaultId = unlocked.Document.VaultId }, unlocked.Document);
        var mergedEntry = Assert.Single(merge.MergedDocument.Entries);
        Assert.Equal("Privat", mergedEntry.Category);
        Assert.True(mergedEntry.IsFavorite);
        Assert.Equal("JBSWY3DPEHPK3PXP", mergedEntry.TotpSecret);
    }

    [Fact]
    public void VerifyCode_AcceptsCurrentAndAdjacentStepAndRejectsInvalid()
    {
        var totp = new TotpService();
        string secret = totp.GenerateNewSecret();
        var now = DateTimeOffset.UtcNow;

        TotpCodeResult current = totp.GenerateCode(secret, now);
        TotpCodeResult previous = totp.GenerateCode(secret, now.AddSeconds(-30));
        TotpCodeResult tooOld = totp.GenerateCode(secret, now.AddSeconds(-90));

        Assert.True(totp.VerifyCode(secret, current.Code, now));
        Assert.True(totp.VerifyCode(secret, $"{current.Code[..3]} {current.Code[3..]}", now));
        Assert.True(totp.VerifyCode(secret, previous.Code, now));
        Assert.False(totp.VerifyCode(secret, tooOld.Code, now));
        Assert.False(totp.VerifyCode(secret, "000000", now));
    }

    [Fact]
    public void RecoveryCodes_HashAndAppTotpFields_SurviveEncryptionAndMerge()
    {
        var totp = new TotpService();
        IReadOnlyList<string> codes = TotpService.GenerateRecoveryCodes(4);
        Assert.Equal(4, codes.Count);
        string hash = TotpService.HashRecoveryCode(codes[0]);
        Assert.Equal(hash, TotpService.HashRecoveryCode(codes[0].Replace("-", "").ToLowerInvariant()));

        var doc = new VaultDocument
        {
            AppTotpEnabled = true,
            AppTotpSecret = totp.GenerateNewSecret(),
            AppTotpRecoveryCodeHashes = codes.Select(TotpService.HashRecoveryCode).ToList(),
            AppTotpUpdatedAtUtc = DateTimeOffset.UtcNow
        };

        var crypto = new VaultCryptoService();
        (byte[] bytes, var created) = crypto.CreateNewVault("StrongMaster#99", doc, FastTestKdf);
        using (created) { }

        using var unlocked = crypto.UnlockWithPassword(bytes, "StrongMaster#99");
        Assert.True(unlocked.Document.AppTotpEnabled);
        Assert.Equal(doc.AppTotpSecret, unlocked.Document.AppTotpSecret);
        Assert.Equal(4, unlocked.Document.AppTotpRecoveryCodeHashes.Count);

        var merged = new VaultMergeService().Merge(new VaultDocument { VaultId = doc.VaultId }, unlocked.Document);
        Assert.True(merged.MergedDocument.AppTotpEnabled);
        Assert.Equal(doc.AppTotpSecret, merged.MergedDocument.AppTotpSecret);
    }
}
