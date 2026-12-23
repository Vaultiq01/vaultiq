using PasswordVault.App.Pages;
using PasswordVault.App.Services;

namespace PasswordVault.App;

public partial class AppShell : Shell
{
    private readonly VaultSessionService _session;
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;

    public AppShell(
        VaultSessionService session,
        LocalizationService loc,
        InactivityAutoLockService autoLock)
    {
        InitializeComponent();
        _session = session;
        _loc = loc;
        _autoLock = autoLock;

        Routing.RegisterRoute(nameof(EntryDetailPage), typeof(EntryDetailPage));
        Routing.RegisterRoute(nameof(PasswordGeneratorPage), typeof(PasswordGeneratorPage));
        Routing.RegisterRoute(nameof(SecurityAuditPage), typeof(SecurityAuditPage));
        Routing.RegisterRoute(nameof(TrashPage), typeof(TrashPage));
        Routing.RegisterRoute(nameof(WifiSyncPage), typeof(WifiSyncPage));
        Routing.RegisterRoute(nameof(SettingsPage), typeof(SettingsPage));
        Routing.RegisterRoute(nameof(SupportPage), typeof(SupportPage));

        _loc.LanguageChanged += OnLanguageChanged;
        Navigated += OnShellNavigated;
        Loaded += (_, _) =>
        {
            ApplySidebarLocalization();
            UpdateShellChromeState();
            UpdateActiveSidebarState();
        };

        ApplySidebarLocalization();
    }

    private void OnLanguageChanged()
    {
        MainThread.BeginInvokeOnMainThread(ApplySidebarLocalization);
    }

    private void ApplySidebarLocalization()
    {
        NavEntriesLabel.Text = _loc.T("NavEntries");
        NavGeneratorLabel.Text = _loc.T("NavGenerator");
        NavAuditLabel.Text = _loc.T("NavAudit");
        NavSyncLabel.Text = _loc.T("NavSync");
        NavTrashLabel.Text = _loc.T("NavTrash");
        NavSupportLabel.Text = _loc.T("NavSupport");
        NavSettingsLabel.Text = _loc.T("NavSettings");
        NavLockButton.Text = _loc.T("NavLockVault");
    }

    private void OnShellNavigated(object? sender, ShellNavigatedEventArgs e)
    {
        UpdateShellChromeState();
        UpdateActiveSidebarState();
    }

    private void UpdateShellChromeState()
    {
        if (!_session.IsUnlocked || CurrentPage is UnlockPage)
        {
            FlyoutBehavior = FlyoutBehavior.Disabled;
            return;
        }

        if (DeviceInfo.Idiom == DeviceIdiom.Phone)
        {
            bool isTopLevel = Current?.CurrentItem?.CurrentItem is not null &&
                              (CurrentPage is VaultListPage or PasswordGeneratorPage or SecurityAuditPage or WifiSyncPage or TrashPage or SupportPage or SettingsPage) &&
                              Navigation.NavigationStack.Count <= 1;
            FlyoutBehavior = isTopLevel ? FlyoutBehavior.Flyout : FlyoutBehavior.Disabled;
        }
        else
        {
            FlyoutBehavior = FlyoutBehavior.Locked;
        }
    }

    private void UpdateActiveSidebarState()
    {
        Page? page = CurrentPage;
        SetNavPillStyle(NavEntriesBorder, NavEntriesLabel, page is VaultListPage or EntryDetailPage);
        SetNavPillStyle(NavGeneratorBorder, NavGeneratorLabel, page is PasswordGeneratorPage);
        SetNavPillStyle(NavAuditBorder, NavAuditLabel, page is SecurityAuditPage);
        SetNavPillStyle(NavSyncBorder, NavSyncLabel, page is WifiSyncPage);
        SetNavPillStyle(NavTrashBorder, NavTrashLabel, page is TrashPage);
        SetNavPillStyle(NavSupportBorder, NavSupportLabel, page is SupportPage);
        SetNavPillStyle(NavSettingsBorder, NavSettingsLabel, page is SettingsPage);
    }

    private static void SetNavPillStyle(Border border, Label label, bool isActive)
    {
        if (Application.Current is null) return;
        var resources = Application.Current.Resources;
        if (isActive)
        {
            border.BackgroundColor = (Color)resources["VaultNavActiveBg"];
            border.Stroke = new SolidColorBrush((Color)resources["VaultNavActiveBorder"]);
            label.TextColor = (Color)resources["VaultText"];
            label.FontAttributes = FontAttributes.Bold;
        }
        else
        {
            border.BackgroundColor = Colors.Transparent;
            border.Stroke = Brush.Transparent;
            label.TextColor = (Color)resources["VaultMutedText"];
            label.FontAttributes = FontAttributes.None;
        }
    }

    private async Task NavigateSidebarAsync(string route)
    {
        _autoLock.RecordActivity();
        if (DeviceInfo.Idiom == DeviceIdiom.Phone)
        {
            FlyoutIsPresented = false;
        }
        await GoToAsync(route);
    }

    private async void OnNavEntriesTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//VaultListPage");
    private async void OnNavGeneratorTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavGenerator");
    private async void OnNavAuditTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavAudit");
    private async void OnNavSyncTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavSync");
    private async void OnNavTrashTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavTrash");
    private async void OnNavSupportTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavSupport");
    private async void OnNavSettingsTapped(object? sender, TappedEventArgs e) => await NavigateSidebarAsync("//NavSettings");

    private async void OnLockVaultClicked(object? sender, EventArgs e)
    {
        if (DeviceInfo.Idiom == DeviceIdiom.Phone)
        {
            FlyoutIsPresented = false;
        }
        _session.Lock();
        await GoToAsync("//UnlockPage");
    }
}
