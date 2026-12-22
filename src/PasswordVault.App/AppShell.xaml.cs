using PasswordVault.App.Pages;

namespace PasswordVault.App;

public partial class AppShell : Shell
{
    public AppShell()
    {
        InitializeComponent();

        Routing.RegisterRoute(nameof(EntryDetailPage), typeof(EntryDetailPage));
        Routing.RegisterRoute(nameof(PasswordGeneratorPage), typeof(PasswordGeneratorPage));
        Routing.RegisterRoute(nameof(SecurityAuditPage), typeof(SecurityAuditPage));
        Routing.RegisterRoute(nameof(TrashPage), typeof(TrashPage));
        Routing.RegisterRoute(nameof(WifiSyncPage), typeof(WifiSyncPage));
        Routing.RegisterRoute(nameof(SettingsPage), typeof(SettingsPage));
        Routing.RegisterRoute(nameof(SupportPage), typeof(SupportPage));
    }
}
