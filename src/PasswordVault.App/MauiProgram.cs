using Microsoft.Extensions.Logging;
using PasswordVault.App.Pages;
using PasswordVault.App.Services;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Security;
using PasswordVault.Core.Sync;

namespace PasswordVault.App;

public static class MauiProgram
{
    public static MauiApp CreateMauiApp()
    {
        var builder = MauiApp.CreateBuilder();
        builder
            .UseMauiApp<App>()
            .ConfigureFonts(fonts =>
            {
                fonts.AddFont("OpenSans-Regular.ttf", "OpenSansRegular");
                fonts.AddFont("OpenSans-Semibold.ttf", "OpenSansSemibold");
            });

#if ANDROID
        builder.Services.AddSingleton<IBiometricVaultService, Platforms.Android.AndroidBiometricVaultService>();
        builder.Services.AddSingleton<IColdKeyStorageService, Platforms.Android.AndroidColdKeyStorageService>();
#elif WINDOWS
        builder.Services.AddSingleton<IBiometricVaultService, Platforms.Windows.WindowsBiometricVaultService>();
        builder.Services.AddSingleton<IColdKeyStorageService, Platforms.Windows.WindowsColdKeyStorageService>();
        builder.Services.AddSingleton<WindowsTrayService>();
        builder.Services.AddSingleton<WindowsBrowserBridgeService>();
#endif

        builder.Services.AddSingleton<VaultSessionService>();
        builder.Services.AddSingleton<LocalizationService>();
        builder.Services.AddSingleton<ThemeService>();
        builder.Services.AddSingleton<InactivityAutoLockService>();
        builder.Services.AddSingleton<ScreenCaptureProtectionService>();
        builder.Services.AddSingleton<KeyboardShortcutService>();
        builder.Services.AddSingleton<PasswordSelectionService>();
        builder.Services.AddSingleton<PasswordGeneratorService>();
        builder.Services.AddSingleton<TotpService>();
        builder.Services.AddSingleton<CsvImportService>();
        builder.Services.AddSingleton<PasswordAuditService>();
        builder.Services.AddSingleton<HibpBreachCheckService>();
        builder.Services.AddSingleton<ColdKeyService>();
        builder.Services.AddSingleton<WifiSyncService>();

        builder.Services.AddTransient<UnlockPage>();
        builder.Services.AddTransient<AppShell>();
        builder.Services.AddTransient<VaultListPage>();
        builder.Services.AddTransient<EntryDetailPage>();
        builder.Services.AddTransient<PasswordGeneratorPage>();
        builder.Services.AddTransient<SecurityAuditPage>();
        builder.Services.AddTransient<TrashPage>();
        builder.Services.AddTransient<SettingsPage>();
        builder.Services.AddTransient<SupportPage>();

#if DEBUG
        builder.Logging.AddDebug();
#endif

        return builder.Build();
    }
}
