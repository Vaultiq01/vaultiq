using System.Text;
using PasswordVault.App.Services;

namespace PasswordVault.App.Pages;

public partial class SupportPage : ContentPage
{
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;

    public SupportPage(LocalizationService loc, InactivityAutoLockService autoLock)
    {
        InitializeComponent();
        _loc = loc;
        _autoLock = autoLock;
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        Shell.SetNavBarIsVisible(this, DeviceInfo.Idiom == DeviceIdiom.Phone || Navigation.NavigationStack.Count > 1);
        _autoLock.RecordActivity();
        ApplyLocalization();
        ConfigureVisibility();
    }

    private void ApplyLocalization()
    {
        Title = _loc.T("SupportTitle");
        DesktopHeaderLabel.Text = _loc.T("SupportTitle");
        HeroTitleLabel.Text = _loc.T("SupportHeroTitle");
        HeroBodyLabel.Text = _loc.T("SupportHeroBody");
        VoluntaryBadgeLabel.Text = _loc.T("SupportVoluntaryBadge");
        WebsiteTitleLabel.Text = _loc.T("SupportWebsiteTitle");
        WebsiteHintLabel.Text = _loc.T("SupportWebsiteHint");
        OpenWebsiteButton.Text = _loc.T("SupportOpenWebBtn");
        OtherMethodsLabel.Text = _loc.T("SupportOtherMethods");

        FeatureTitleLabel.Text = _loc.T("FeatureCardTitle");
        FeatureHintLabel.Text = _loc.T("FeatureCardHint");
        FeatureTitleEntry.Placeholder = _loc.T("FeatureTitlePlaceholder");
        FeatureBodyEditor.Placeholder = _loc.T("FeatureBodyPlaceholder");
        IncludeDeviceLabel.Text = _loc.T("FeatureIncludeDevice");
        SendEmailFeatureButton.Text = _loc.T("FeatureSendEmailBtn");
        SendGitHubFeatureButton.Text = _loc.T("FeatureSendGitHubBtn");
    }

    private void ConfigureVisibility()
    {
        BuyMeACoffeeButton.IsVisible = !string.IsNullOrWhiteSpace(SupportConfig.BuyMeACoffeeUrl);
        GitHubSponsorsButton.IsVisible = !string.IsNullOrWhiteSpace(SupportConfig.GitHubSponsorsUrl);
        PayPalButton.IsVisible = !string.IsNullOrWhiteSpace(SupportConfig.PayPalMeUrl);

        SendEmailFeatureButton.IsVisible = !string.IsNullOrWhiteSpace(SupportConfig.FeatureRequestEmail);
        SendGitHubFeatureButton.IsVisible = !string.IsNullOrWhiteSpace(SupportConfig.GitHubIssuesNewUrl);
    }

    private async void OnOpenWebsiteClicked(object? sender, EventArgs e)
    {
        await OpenExternalHttpsAsync(SupportConfig.DonationWebsiteUrl);
    }

    private async void OnSendFeatureEmailClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (!TryBuildFeaturePayload(out string subject, out string body))
        {
            return;
        }

        if (SupportConfig.IsPlaceholder(SupportConfig.FeatureRequestEmail))
        {
            await ClipboardHelper.CopyWithAutoClearAsync($"{subject}\n\n{body}", isSensitive: false);
            await DisplayAlertAsync(
                _loc.T("SupportSetupNeededTitle"),
                _loc.T("SupportSetupNeededMsg") + "\n\n" + _loc.T("FeatureCopiedFallback"),
                _loc.T("Ok"));
            return;
        }

        string mailto = $"mailto:{SupportConfig.FeatureRequestEmail}?subject={Uri.EscapeDataString("[Vaultiq] " + subject)}&body={Uri.EscapeDataString(body)}";
        if (Uri.TryCreate(mailto, UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeMailto)
        {
            await Launcher.Default.OpenAsync(uri);
        }
    }

    private async void OnSendFeatureGitHubClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (!TryBuildFeaturePayload(out string subject, out string body))
        {
            return;
        }

        if (SupportConfig.IsPlaceholder(SupportConfig.GitHubIssuesNewUrl))
        {
            await ClipboardHelper.CopyWithAutoClearAsync($"{subject}\n\n{body}", isSensitive: false);
            await DisplayAlertAsync(
                _loc.T("SupportSetupNeededTitle"),
                _loc.T("SupportSetupNeededMsg") + "\n\n" + _loc.T("FeatureCopiedFallback"),
                _loc.T("Ok"));
            return;
        }

        string separator = SupportConfig.GitHubIssuesNewUrl.Contains('?') ? "&" : "?";
        string url = $"{SupportConfig.GitHubIssuesNewUrl}{separator}title={Uri.EscapeDataString(subject)}&body={Uri.EscapeDataString(body)}";
        await OpenExternalHttpsAsync(url);
    }

    private bool TryBuildFeaturePayload(out string subject, out string body)
    {
        subject = (FeatureTitleEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(subject))
        {
            StatusLabel.Text = _loc.T("FeatureMissingText");
            StatusLabel.IsVisible = true;
            body = string.Empty;
            return false;
        }

        var sb = new StringBuilder();
        string details = (FeatureBodyEditor.Text ?? string.Empty).Trim();
        if (!string.IsNullOrEmpty(details))
        {
            sb.AppendLine(details);
            sb.AppendLine();
        }

        if (IncludeDeviceCheckBox.IsChecked)
        {
            sb.AppendLine("---");
            sb.AppendLine($"App: Vaultiq {AppInfo.Current.VersionString}");
            sb.AppendLine($"Platform: {DeviceInfo.Current.Platform} {DeviceInfo.Current.VersionString}");
        }

        body = sb.ToString().TrimEnd();
        return true;
    }

    private async void OnOpenBuyMeACoffeeClicked(object? sender, EventArgs e) =>
        await OpenExternalHttpsAsync(SupportConfig.BuyMeACoffeeUrl);

    private async void OnOpenGitHubSponsorsClicked(object? sender, EventArgs e) =>
        await OpenExternalHttpsAsync(SupportConfig.GitHubSponsorsUrl);

    private async void OnOpenPayPalClicked(object? sender, EventArgs e) =>
        await OpenExternalHttpsAsync(SupportConfig.PayPalMeUrl);

    private async Task OpenExternalHttpsAsync(string url)
    {
        _autoLock.RecordActivity();

        if (SupportConfig.IsPlaceholder(url))
        {
            await DisplayAlertAsync(
                _loc.T("SupportSetupNeededTitle"),
                _loc.T("SupportSetupNeededMsg"),
                _loc.T("Ok"));
            return;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            await DisplayAlertAsync(_loc.T("Error"), "Endast HTTPS-länkar tillåts.", _loc.T("Ok"));
            return;
        }

        await Launcher.Default.OpenAsync(uri);
    }
}
