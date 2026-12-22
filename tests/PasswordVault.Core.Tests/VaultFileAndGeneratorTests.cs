using PasswordVault.Core.Security;
using PasswordVault.Core.Storage;

namespace PasswordVault.Core.Tests;

public class VaultFileAndGeneratorTests
{
    [Fact]
    public async Task SaveAtomically_CreatesFileAndBackupWithoutTempLeftovers()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "VaultTests_" + Guid.NewGuid().ToString("N"));
        string vaultPath = Path.Combine(tempDir, "my.vault");
        var fileService = new VaultFileService();

        try
        {
            byte[] v1 = [1, 2, 3, 4];
            byte[] v2 = [5, 6, 7, 8, 9];

            await fileService.SaveAtomicallyAsync(vaultPath, v1);
            await fileService.SaveAtomicallyAsync(vaultPath, v2);

            Assert.Equal(v2, await fileService.ReadAllBytesAsync(vaultPath));
            Assert.True(File.Exists(vaultPath + ".bak"));
            Assert.Equal(v1, await File.ReadAllBytesAsync(vaultPath + ".bak"));
            Assert.False(File.Exists(vaultPath + ".tmp"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void GeneratePassword_RespectsLengthAndCharacterSets()
    {
        var gen = new PasswordGeneratorService();
        var options = new PasswordGeneratorOptions(
            Length: 24,
            IncludeUppercase: true,
            IncludeLowercase: true,
            IncludeDigits: true,
            IncludeSymbols: true,
            ExcludeAmbiguous: true);

        string password = gen.GeneratePassword(options);

        Assert.Equal(24, password.Length);
        Assert.Contains(password, char.IsUpper);
        Assert.Contains(password, char.IsLower);
        Assert.Contains(password, char.IsDigit);
        Assert.Contains(password, c => !char.IsLetterOrDigit(c));
        Assert.DoesNotContain(password, c => "0Oo1lI".Contains(c));
    }

    [Fact]
    public void GeneratePassphrase_ReturnsExpectedWordCount()
    {
        var gen = new PasswordGeneratorService();
        string phrase = gen.GeneratePassphrase(new PassphraseOptions(WordCount: 6, Separator: "-", CapitalizeWords: true, AppendDigit: true));

        string[] parts = phrase.Split('-');
        Assert.Equal(6, parts.Length);
        Assert.Contains(phrase, char.IsDigit);
    }
}
