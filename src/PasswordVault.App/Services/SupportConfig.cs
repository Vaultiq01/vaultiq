namespace PasswordVault.App.Services;

public static class SupportConfig
{
    public const string DonationWebsiteUrl = "https://vaultiq01.github.io/vaultiq-web/";

    // Leave empty ("") to hide a specific support link in the UI.
    public const string BuyMeACoffeeUrl = "https://buymeacoffee.com/vaultiq01";
    public const string GitHubSponsorsUrl = "";
    public const string PayPalMeUrl = "https://paypal.me/Vaultiq";

    public const string FeatureRequestEmail = "vaultiq01@outlook.com";
    public const string GitHubIssuesNewUrl = "https://github.com/vaultiq01/vaultiq/issues/new";

    public static bool IsPlaceholder(string value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Contains("example.com", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("exempel.se", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("yourname", StringComparison.OrdinalIgnoreCase) ||
        value.Contains("DITT-GITHUB-NAMN", StringComparison.OrdinalIgnoreCase);
}
