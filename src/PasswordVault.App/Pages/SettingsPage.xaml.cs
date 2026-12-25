using PasswordVault.App.Services;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Security;
using QRCoder;

namespace PasswordVault.App.Pages;

public partial class SettingsPage : ContentPage
{
    private static readonly (string Label, int Minutes)[] TimeoutOptions =
    [
        ("1 minut", 1),
        ("2 minuter", 2),
        ("5 minuter", 5),
        ("15 minuter", 15),
        ("30 minuter", 30),
        ("Aldrig", 0)
    ];

    private const string LastBackupUtcPreferenceKey = "LastEncryptedBackupUtc";

    private readonly VaultSessionService _session;
    private readonly IBiometricVaultService _biometrics;
    private readonly InactivityAutoLockService _autoLock;
    private readonly ScreenCaptureProtectionService _screenProtection;
#if WINDOWS
    private readonly WindowsTrayService _tray;
    private readonly WindowsBrowserBridgeService _browserBridge;
#endif
    private readonly TotpService _totp;
    private readonly CsvImportService _csvImport;
    private readonly IColdKeyStorageService _coldKeyStorage;
    private readonly LocalizationService _loc;
    private readonly ThemeService _theme;
    private bool _isAvailable;
    private bool _isEnrolled;
    private bool _suppressAutoLockEvents;

    private string? _pendingTotpSecret;
    private IReadOnlyList<string>? _pendingRecoveryCodes;
    private List<(string DriveRoot, string Label, string? ExistingColdFilePath)> _usbDrives = [];
    private string? _latestGeneratedPaperCode;
    private bool _coldKeyAdvancedVisible;

    public SettingsPage(
        VaultSessionService session,
        IBiometricVaultService biometrics,
        InactivityAutoLockService autoLock,
        ScreenCaptureProtectionService screenProtection,
#if WINDOWS
        WindowsTrayService tray,
        WindowsBrowserBridgeService browserBridge,
#endif
        TotpService totp,
        CsvImportService csvImport,
        IColdKeyStorageService coldKeyStorage,
        LocalizationService loc,
        ThemeService theme)
    {
        InitializeComponent();
        _session = session;
        _biometrics = biometrics;
        _autoLock = autoLock;
        _screenProtection = screenProtection;
#if WINDOWS
        _tray = tray;
        _browserBridge = browserBridge;
#endif
        _totp = totp;
        _csvImport = csvImport;
        _coldKeyStorage = coldKeyStorage;
        _loc = loc;
        _theme = theme;

        _suppressAutoLockEvents = true;
        AutoLockPicker.ItemsSource = TimeoutOptions.Select(o => o.Label).ToList();
        LanguagePicker.ItemsSource = LocalizationService.SupportedOptions.Select(o => o.DisplayName).ToList();
        _suppressAutoLockEvents = false;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (!_session.IsUnlocked)
        {
            await Shell.Current.GoToAsync("//UnlockPage");
            return;
        }

        _autoLock.RecordActivity();
        await RefreshUiAsync();
    }

    private async Task RefreshUiAsync()
    {
        _isAvailable = await _biometrics.IsAvailableAsync();
        _isEnrolled = _isAvailable && await _biometrics.IsEnrolledAsync();

        BiometricTitleLabel.Text = _biometrics.ProviderDisplayName;
        if (!_isAvailable)
        {
            BiometricStatusLabel.Text = $"{_biometrics.ProviderDisplayName} är inte tillgängligt eller konfigurerat på den här enheten.";
            BiometricToggleButton.IsVisible = false;
        }
        else if (_isEnrolled)
        {
            BiometricStatusLabel.Text = $"{_biometrics.ProviderDisplayName} är aktiverat. Datanyckeln skyddas av enhetens säkerhetshårdvara.";
            BiometricToggleButton.Text = $"Inaktivera {_biometrics.ProviderDisplayName}";
            BiometricToggleButton.BackgroundColor = (Color)Application.Current!.Resources["VaultSurfaceAlt"];
            BiometricToggleButton.TextColor = (Color)Application.Current!.Resources["VaultText"];
            BiometricToggleButton.IsVisible = true;
        }
        else
        {
            BiometricStatusLabel.Text = $"Aktivera {_biometrics.ProviderDisplayName} för snabb och säker upplåsning.";
            BiometricToggleButton.Text = $"Aktivera {_biometrics.ProviderDisplayName}";
            BiometricToggleButton.BackgroundColor = (Color)Application.Current!.Resources["Primary"];
            BiometricToggleButton.TextColor = (Color)Application.Current!.Resources["PrimaryDarkText"];
            BiometricToggleButton.IsVisible = true;
        }

        bool appTotpEnabled = _session.IsAppTotpEnabled;
        if (appTotpEnabled)
        {
            AppTotpStatusLabel.Text = $"Google Authenticator är AKTIVERAT som extra krav vid inloggning. (Återställningskoder kvar: {_session.RemainingRecoveryCodesCount})";
            AppTotpStartButton.Text = "Inaktivera Google Authenticator";
            AppTotpStartButton.BackgroundColor = (Color)Application.Current!.Resources["VaultSurfaceAlt"];
            AppTotpStartButton.TextColor = (Color)Application.Current!.Resources["Danger"];
            AppTotpStartButton.IsVisible = true;
            AppTotpSetupPanel.IsVisible = false;
        }
        else
        {
            AppTotpStatusLabel.Text = "Kräv en 6-siffrig kod från Google Authenticator varje gång valvet låses upp.";
            AppTotpStartButton.Text = "Aktivera Google Authenticator";
            AppTotpStartButton.BackgroundColor = (Color)Application.Current!.Resources["Tertiary"];
            AppTotpStartButton.TextColor = Colors.White;
            AppTotpStartButton.IsVisible = !AppTotpSetupPanel.IsVisible;
        }

        _suppressAutoLockEvents = true;
        int currentMinutes = _autoLock.AutoLockMinutes;
        int idx = Array.FindIndex(TimeoutOptions, o => o.Minutes == currentMinutes);
        AutoLockPicker.SelectedIndex = idx >= 0 ? idx : 2;
        LockOnBackgroundSwitch.IsToggled = _autoLock.LockOnBackground;
        ScreenCaptureSwitch.IsToggled = _screenProtection.IsEnabled;
        LanguagePicker.SelectedIndex = _loc.GetSelectedOptionIndex();
        _suppressAutoLockEvents = false;

        ApplyLocalization();

        (int active, int deleted) = _session.GetCounts();
        CountsLabel.Text = _loc.Format("AccountsCountFormat", active, deleted);
        DbPathLabel.Text = _loc.Format("VaultFileFormat", _session.VaultFilePath);
#if WINDOWS
        OpenDbFolderButton.IsVisible = true;
        ShortcutsHintLabel.IsVisible = true;
        WindowsTrayCard.IsVisible = true;
        BrowserBridgeCard.IsVisible = true;
        _suppressAutoLockEvents = true;
        MinimizeToTraySwitch.IsToggled = _tray.MinimizeToTrayOnClose;
        BrowserBridgeSwitch.IsToggled = _browserBridge.IsBridgeEnabled;
        if (string.IsNullOrWhiteSpace(ExtensionIdEntry.Text))
        {
            ExtensionIdEntry.Text = _browserBridge.SavedExtensionId;
        }
        _suppressAutoLockEvents = false;
        UpdateBrowserBridgeUi();
#endif
#if ANDROID
        if (OperatingSystem.IsAndroidVersionAtLeast(26))
        {
            AndroidAutofillCard.IsVisible = true;
            var afm = (global::Android.Views.Autofill.AutofillManager?)Platform.CurrentActivity?.GetSystemService(Java.Lang.Class.FromType(typeof(global::Android.Views.Autofill.AutofillManager)));
            bool afEnabled = afm?.HasEnabledAutofillServices ?? false;
            AndroidAutofillStatusLabel.Text = afEnabled
                ? _loc.T("AutofillEnabledText")
                : _loc.T("AndroidAutofillHint");
        }
#endif
    }

    private void ApplyLocalization()
    {
        Title = _loc.T("SettingsTitle");
        DesktopHeaderLabel.Text = _loc.T("SettingsTitle");
        LanguageTitleLabel.Text = _loc.T("LanguageSection");
        LanguageHintLabel.Text = _loc.T("LanguageHint");
        ThemeTitleLabel.Text = _loc.T("ThemeSection");
        ThemeHintLabel.Text = _loc.T("ThemeHint");
        RefreshThemePickerItems();
        AndroidAutofillTitleLabel.Text = _loc.T("AndroidAutofillSection");
        AndroidAutofillButton.Text = _loc.T("EnableAutofillBtn");
        AppTotpTitleLabel.Text = _loc.T("GoogleAuthSection");
        ImportBackupTitleLabel.Text = _loc.T("ImportBackupSection");
        ImportBackupHintLabel.Text = _loc.T("ImportBackupHint");
        OpenAuditButton.Text = _loc.T("OpenAuditBtn");
        OpenTrashButton.Text = _loc.T("OpenTrashBtn");
        ImportCsvButton.Text = _loc.T("ImportCsvBtn");
        ExportBackupButton.Text = _loc.T("ExportBackupBtn");
        ImportBackupButton.Text = _loc.T("ImportBackupBtn");
        ColdKeyBadgeLabel.Text = _loc.T("ColdKeyBadge");
        ColdKeyTitleLabel.Text = _loc.T("ColdKeySection");
        ColdKeyHintLabel.Text = _loc.T("ColdKeyHint");
        ColdKeyRefreshUsbButton.Text = _loc.T("ColdKeyRefreshUsbBtn");
        ColdKeyAndroidUsbHintLabel.Text = _loc.T("ColdKeyAndroidUsbHint");
        ColdKeyToggleAdvancedButton.Text = _coldKeyAdvancedVisible
            ? _loc.T("ColdKeyAdvancedHide")
            : _loc.T("ColdKeyAdvancedShow");
        ColdKeyOptionalPaperEntry.Placeholder = _loc.T("ColdKeyPaperOptPlaceholder");
#if ANDROID
        ColdKeyWriteButton.Text = _loc.T("ColdKeyWriteAndroidBtn");
#else
        ColdKeyWriteButton.Text = _loc.T("ColdKeyWriteBtn");
#endif
        ColdKeyPaperWarningLabel.Text = _loc.T("ColdKeyPaperWarning");
        ColdKeyCopyPaperButton.Text = _loc.T("ColdKeyCopyPaperBtn");
        ColdKeyHidePaperButton.Text = _loc.T("ColdKeyHidePaperBtn");
        ScreenCaptureTitleLabel.Text = _loc.T("ScreenCaptureSection");
        ScreenCaptureHintLabel.Text = _loc.T("ScreenCaptureHint");
        ScreenCaptureToggleLabel.Text = _loc.T("ScreenCaptureToggle");
        TrayTitleLabel.Text = _loc.T("TraySection");
        TrayHintLabel.Text = _loc.T("TrayHint");
        TrayCloseToggleLabel.Text = _loc.T("TrayCloseToggle");
        HideToTrayButton.Text = _loc.T("HideToTrayBtn");
        BrowserBridgeTitleLabel.Text = _loc.T("BrowserBridgeSection");
        BrowserBridgeHintLabel.Text = _loc.T("BrowserBridgeHint");
        BrowserBridgeToggleLabel.Text = _loc.T("BrowserBridgeToggle");
        ExtensionIdEntry.Placeholder = _loc.T("ExtensionIdPlaceholder");
        UpdateBrowserBridgeUi();
        UpdateLastBackupLabel();
        RefreshColdKeyUsbPicker();
        DbInfoTitleLabel.Text = _loc.T("DbInfoSection");
        OpenDbFolderButton.Text = _loc.T("OpenExplorerBtn");
        SupportAppButton.Text = _loc.T("SupportTitle");
        LockNowButton.Text = _loc.T("LockNowBtn");
    }

    private void UpdateBrowserBridgeUi()
    {
#if WINDOWS
        bool isRegistered = _browserBridge.IsNativeHostRegistered();
        bool isEnabled = _browserBridge.IsBridgeEnabled;

        if (isRegistered && isEnabled)
        {
            RegisterBridgeButton.Text = _loc.T("BridgeActivatedBtn");
            RegisterBridgeButton.BackgroundColor = (Color)Application.Current!.Resources["Success"];
            BrowserBridgeStatusLabel.Text = _loc.T("BridgeActivatedStatus");
            BrowserBridgeStatusLabel.TextColor = (Color)Application.Current!.Resources["SuccessGlow"];
        }
        else
        {
            RegisterBridgeButton.Text = _loc.T("RegisterBridgeBtn");
            RegisterBridgeButton.BackgroundColor = (Color)Application.Current!.Resources["Tertiary"];
            BrowserBridgeStatusLabel.Text = isRegistered
                ? _loc.T("BridgeRegisteredOk")
                : _loc.T("BrowserBridgeHint");
            BrowserBridgeStatusLabel.TextColor = (Color)Application.Current!.Resources["VaultMutedText"];
        }
#else
        RegisterBridgeButton.Text = _loc.T("RegisterBridgeBtn");
#endif
    }

    private void UpdateLastBackupLabel()
    {
        string raw = Preferences.Default.Get(LastBackupUtcPreferenceKey, string.Empty);
        if (DateTimeOffset.TryParse(raw, out DateTimeOffset lastUtc))
        {
            LastBackupLabel.Text = _loc.Format("LastBackupAt", lastUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"));
        }
        else
        {
            LastBackupLabel.Text = _loc.T("LastBackupNever");
        }
    }

    private void OnScreenCaptureToggled(object? sender, ToggledEventArgs e)
    {
        if (_suppressAutoLockEvents) return;
        _autoLock.RecordActivity();
        _screenProtection.IsEnabled = e.Value;
        ShowStatus(_loc.T(e.Value ? "ScreenCaptureEnabledMsg" : "ScreenCaptureDisabledMsg"), isError: false);
    }

    private void OnMinimizeToTrayToggled(object? sender, ToggledEventArgs e)
    {
        if (_suppressAutoLockEvents) return;
        _autoLock.RecordActivity();
#if WINDOWS
        _tray.MinimizeToTrayOnClose = e.Value;
#endif
    }

    private void OnHideToTrayClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
#if WINDOWS
        _tray.HideToTray();
#endif
    }

    private void OnBrowserBridgeToggled(object? sender, ToggledEventArgs e)
    {
        if (_suppressAutoLockEvents) return;
        _autoLock.RecordActivity();
#if WINDOWS
        _browserBridge.IsBridgeEnabled = e.Value;
        if (e.Value)
        {
            _browserBridge.EnsureStarted();
        }
        UpdateBrowserBridgeUi();
#endif
    }

    private void OnRegisterBrowserBridgeClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
#if WINDOWS
        try
        {
            _ = _browserBridge.RegisterNativeHost(ExtensionIdEntry.Text ?? string.Empty);
            _suppressAutoLockEvents = true;
            BrowserBridgeSwitch.IsToggled = true;
            _suppressAutoLockEvents = false;
            UpdateBrowserBridgeUi();
            ShowStatus(_loc.T("BridgeRegisteredOk"), isError: false);
        }
        catch (Exception ex)
        {
            ShowStatus(ex.Message, isError: true);
        }
#endif
    }

    private async void OnLanguagePickerChanged(object? sender, EventArgs e)
    {
        int idx = LanguagePicker.SelectedIndex;
        if (_suppressAutoLockEvents || idx < 0 || idx >= LocalizationService.SupportedOptions.Count) return;
        _loc.SetLanguagePreference(LocalizationService.SupportedOptions[idx].Code);
        await RefreshUiAsync();
    }

    private void RefreshThemePickerItems()
    {
        _suppressAutoLockEvents = true;
        ThemePicker.ItemsSource = new List<string>
        {
            _loc.T("ThemeOptDark"),
            _loc.T("ThemeOptLight"),
            _loc.T("ThemeOptSystem")
        };
        ThemePicker.SelectedIndex = _theme.GetSelectedOptionIndex();
        _suppressAutoLockEvents = false;
    }

    private async void OnThemePickerChanged(object? sender, EventArgs e)
    {
        int idx = ThemePicker.SelectedIndex;
        if (_suppressAutoLockEvents || idx < 0 || idx > 2) return;
        _autoLock.RecordActivity();
        _theme.SetThemePreference(ThemeService.CodeFromIndex(idx));
        await RefreshUiAsync();
        string chosenLabel = ThemePicker.ItemsSource?[idx]?.ToString() ?? string.Empty;
        ShowStatus(_loc.Format("ThemeUpdatedMsg", chosenLabel), isError: false);
    }

    private async void OnOpenTrashClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        await Shell.Current.GoToAsync(nameof(TrashPage));
    }

    private void OnOpenAndroidAutofillSettingsClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
#if ANDROID
        if (OperatingSystem.IsAndroidVersionAtLeast(26) && Platform.CurrentActivity is not null)
        {
            try
            {
                var intent = new global::Android.Content.Intent(global::Android.Provider.Settings.ActionRequestSetAutofillService);
                intent.SetData(global::Android.Net.Uri.Parse($"package:{Platform.CurrentActivity.PackageName}"));
                Platform.CurrentActivity.StartActivity(intent);
            }
            catch (Exception ex)
            {
                ShowStatus(ex.Message, isError: true);
            }
        }
#endif
    }

    private async void OnOpenSecurityAuditClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        await Shell.Current.GoToAsync(nameof(SecurityAuditPage));
    }

    private async void OnImportCsvClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        try
        {
            FileResult? picked = await FilePicker.Default.PickAsync(new PickOptions
            {
                PickerTitle = "Välj CSV-export från webbläsare (Chrome/Edge/Firefox/Bitwarden)",
                FileTypes = new FilePickerFileType(new Dictionary<DevicePlatform, IEnumerable<string>>
                {
                    { DevicePlatform.WinUI, new[] { ".csv" } },
                    { DevicePlatform.Android, new[] { "text/csv", "text/comma-separated-values", "*/*" } }
                })
            });

            if (picked is null) return;

            CsvImportResult parsed = await _csvImport.ParseFileAsync(picked.FullPath);
            if (parsed.Entries.Count == 0)
            {
                await DisplayAlertAsync("Inga poster hittades", "Filen innehöll inga giltiga konton att importera.", "OK");
                return;
            }

            bool confirm = await DisplayAlertAsync(
                $"Importera {parsed.Entries.Count} konton?",
                $"Format: {parsed.DetectedFormat}. Alla poster krypteras direkt in i ditt valv.\n\nViktigt för säkerheten: radera den okrypterade CSV-filen efter importen!",
                "Importera",
                "Avbryt");
            if (!confirm) return;

            int added = await _session.ImportEntriesAsync(parsed.Entries);
            await RefreshUiAsync();
            await DisplayAlertAsync(
                "Import klar!",
                $"{added} konton krypterades och lades till i valvet.\n\nKom ihåg att ta bort {picked.FileName} från datorn/mobilen så inga lösenord ligger kvar okrypterade.",
                "OK");
        }
        catch (Exception ex)
        {
            ShowStatus($"Import misslyckades: {ex.Message}", isError: true);
        }
    }

    private async void OnExportBackupClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        try
        {
            string fileName = $"Vaultiq-backup-{DateTime.Now:yyyyMMdd-HHmm}.vaultiq";
#if WINDOWS
            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            string destPath = Path.Combine(docs, fileName);
            await _session.ExportEncryptedBackupAsync(destPath);
            Preferences.Default.Set(LastBackupUtcPreferenceKey, DateTimeOffset.UtcNow.ToString("O"));
            UpdateLastBackupLabel();
            ShowStatus($"Krypterad backup sparad i Dokument: {fileName}", isError: false);
            await DisplayAlertAsync(
                "Krypterad backup skapad",
                $"Filen har sparats krypterad (AES-256-GCM) på:\n{destPath}",
                "OK");
#else
            string tempCopy = Path.Combine(FileSystem.CacheDirectory, fileName);
            await _session.ExportEncryptedBackupAsync(tempCopy);
            Preferences.Default.Set(LastBackupUtcPreferenceKey, DateTimeOffset.UtcNow.ToString("O"));
            UpdateLastBackupLabel();
            await Share.Default.RequestAsync(new ShareFileRequest
            {
                Title = "Krypterad Vaultiq-backup",
                File = new ShareFile(tempCopy)
            });
#endif
        }
        catch (Exception ex)
        {
            ShowStatus($"Kunde inte exportera backup: {ex.Message}", isError: true);
        }
    }

    private void RefreshColdKeyUsbPicker()
    {
        _usbDrives = VaultSessionService.GetRemovableUsbDrives().ToList();
        var options = _usbDrives
            .Select(d => $"{d.DriveRoot} ({d.Label})" + (d.ExistingColdFilePath is not null ? " ★" : ""))
            .ToList();

#if WINDOWS
        options.Add(_loc.T("ColdKeyChooseLocationOpt"));
        ColdKeyUsbPickerRow.IsVisible = true;
        ColdKeyAndroidInfoBox.IsVisible = false;
#else
        bool hasDirectDrives = options.Count > 0;
        ColdKeyUsbPickerRow.IsVisible = hasDirectDrives;
        ColdKeyAndroidInfoBox.IsVisible = !hasDirectDrives;
        if (hasDirectDrives)
        {
            options.Add(_loc.T("ColdKeyChooseLocationOpt"));
        }
#endif
        ColdKeyUsbPicker.ItemsSource = options;
        if (options.Count > 0)
        {
            ColdKeyUsbPicker.SelectedIndex = 0;
        }
    }

    private void OnRefreshColdKeyUsbClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        RefreshColdKeyUsbPicker();
        ShowStatus(_usbDrives.Count > 0
            ? $"{_usbDrives.Count} USB-minne(n) hittades."
            : _loc.T("ColdKeyNoUsbPicked"), isError: false);
    }

    private void OnToggleColdKeyAdvancedClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        _coldKeyAdvancedVisible = !_coldKeyAdvancedVisible;
        ColdKeyOptionalPaperBorder.IsVisible = _coldKeyAdvancedVisible;
        ColdKeyToggleAdvancedButton.Text = _coldKeyAdvancedVisible
            ? _loc.T("ColdKeyAdvancedHide")
            : _loc.T("ColdKeyAdvancedShow");
    }

    private async void OnWriteColdKeyClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        ColdKeyWriteButton.IsEnabled = false;
        try
        {
            string? existingPaper = string.IsNullOrWhiteSpace(ColdKeyOptionalPaperEntry.Text)
                ? null
                : ColdKeyOptionalPaperEntry.Text;

            string? selectedDriveRoot = ColdKeyUsbPickerRow.IsVisible
                && ColdKeyUsbPicker.SelectedIndex >= 0
                && ColdKeyUsbPicker.SelectedIndex < _usbDrives.Count
                ? _usbDrives[ColdKeyUsbPicker.SelectedIndex].DriveRoot
                : null;

            if (selectedDriveRoot is not null)
            {
                (string coldPath, string paperCode) = await _session.WriteColdKeyToDirectoryAsync(selectedDriveRoot, existingPaper);
                RevealColdKeyPaperResult(paperCode);
                RefreshColdKeyUsbPicker();
                ShowStatus(_loc.T("ColdKeySavedStatus"), isError: false);
                await DisplayAlertAsync(
                    _loc.T("ColdKeySection"),
                    $"{coldPath}\n\n{_loc.T("ColdKeyPaperWarning")}\n{paperCode}",
                    _loc.T("Ok"));
            }
            else
            {
                ColdKeyCreationResult bundle = await _session.CreateColdKeyBundleAsync(existingPaper);
                string? savedTarget = await _coldKeyStorage.SaveColdKeyInteractiveAsync(
                    ColdKeyService.ColdFileName,
                    bundle.ColdFileBytes);

                if (string.IsNullOrEmpty(savedTarget))
                {
                    ShowStatus(_loc.T("ColdKeyCancelled"), isError: false);
                    return;
                }

                RevealColdKeyPaperResult(bundle.PaperCode);
                ShowStatus(_loc.T("ColdKeySavedStatus"), isError: false);
                await DisplayAlertAsync(
                    _loc.T("ColdKeySection"),
                    $"{savedTarget}\n\n{_loc.T("ColdKeyPaperWarning")}\n{bundle.PaperCode}",
                    _loc.T("Ok"));
            }
        }
        catch (Exception ex)
        {
            ShowStatus(ex.Message, isError: true);
        }
        finally
        {
            ColdKeyWriteButton.IsEnabled = true;
        }
    }

    private void RevealColdKeyPaperResult(string paperCode)
    {
        _latestGeneratedPaperCode = paperCode;
        ColdKeyPaperCodeValueLabel.Text = paperCode;
        ColdKeyPaperResultBox.IsVisible = true;
        ColdKeyOptionalPaperEntry.Text = string.Empty;
    }

    private void OnHideColdKeyPaperClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        _latestGeneratedPaperCode = null;
        ColdKeyPaperCodeValueLabel.Text = string.Empty;
        ColdKeyPaperResultBox.IsVisible = false;
    }

    private async void OnCopyColdKeyPaperClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (string.IsNullOrEmpty(_latestGeneratedPaperCode)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(_latestGeneratedPaperCode, isSensitive: true, clearAfterSeconds: 60);
        ShowStatus("Papperskod kopierad (rensas om 60s).", isError: false);
    }

    private async void OnImportBackupClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        try
        {
            FileResult? picked = await FilePicker.Default.PickAsync(new PickOptions
            {
                PickerTitle = "Välj krypterad Vaultiq-fil (.vaultiq eller .pvalv)",
                FileTypes = new FilePickerFileType(new Dictionary<DevicePlatform, IEnumerable<string>>
                {
                    { DevicePlatform.WinUI, new[] { ".vaultiq", ".pvalv" } },
                    { DevicePlatform.Android, new[] { "*/*" } }
                })
            });

            if (picked is null) return;

            bool confirm = await DisplayAlertAsync(
                "Återställ från backup?",
                "Detta ersätter ditt nuvarande valv på den här enheten med den valda krypterade backupfilen.",
                "Återställ",
                "Avbryt");
            if (!confirm) return;

            await _session.RestoreFromEncryptedBackupFileAsync(picked.FullPath);
            await DisplayAlertAsync(
                "Backup återställd",
                "Valvet har ersatts. Lås upp det med backupens huvudlösenord.",
                "OK");
            await Shell.Current.GoToAsync("//UnlockPage");
        }
        catch (Exception ex)
        {
            ShowStatus($"Kunde inte återställa backup: {ex.Message}", isError: true);
        }
    }

    private void OnOpenDbFolderClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
#if WINDOWS
        try
        {
            if (File.Exists(_session.VaultFilePath))
            {
                System.Diagnostics.Process.Start("explorer.exe", $"/select,\"{_session.VaultFilePath}\"");
            }
            else
            {
                string? dir = Path.GetDirectoryName(_session.VaultFilePath);
                if (!string.IsNullOrEmpty(dir))
                {
                    System.Diagnostics.Process.Start("explorer.exe", $"\"{dir}\"");
                }
            }
        }
        catch (Exception ex)
        {
            ShowStatus($"Kunde inte öppna Utforskaren: {ex.Message}", isError: true);
        }
#endif
    }

    private async void OnAppTotpStartOrDisableClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();

        if (_session.IsAppTotpEnabled)
        {
            bool confirm = await DisplayAlertAsync(
                "Inaktivera Google Authenticator?",
                "Efter detta räcker huvudlösenord (eller Windows Hello / fingeravtryck) för att låsa upp valvet.",
                "Inaktivera",
                "Avbryt");
            if (!confirm) return;

            await _session.DisableAppTotpAsync();
            ShowStatus("Google Authenticator-inloggning inaktiverat.", isError: false);
            await RefreshUiAsync();
            return;
        }

        _pendingTotpSecret = _totp.GenerateNewSecret();
        _pendingRecoveryCodes = TotpService.GenerateRecoveryCodes(4);

        string accountName = string.IsNullOrWhiteSpace(DeviceInfo.Current.Name)
            ? "MittValv"
            : DeviceInfo.Current.Name;
        string otpAuthUri = _totp.BuildOtpAuthUri("Vaultiq", accountName, _pendingTotpSecret);

        using var qrGenerator = new QRCodeGenerator();
        using var qrData = qrGenerator.CreateQrCode(otpAuthUri, QRCodeGenerator.ECCLevel.M);
        var pngQr = new PngByteQRCode(qrData);
        byte[] pngBytes = pngQr.GetGraphic(10);
        SetupQrImage.Source = ImageSource.FromStream(() => new MemoryStream(pngBytes));

        SetupSecretLabel.Text = _pendingTotpSecret;
        RecoveryCodesLabel.Text = string.Join("   ", _pendingRecoveryCodes);
        VerifySetupCodeEntry.Text = string.Empty;

        AppTotpSetupPanel.IsVisible = true;
        AppTotpStartButton.IsVisible = false;
    }

    private async void OnCopySetupSecretClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (string.IsNullOrEmpty(_pendingTotpSecret)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(_pendingTotpSecret, isSensitive: true, clearAfterSeconds: 60);
        ShowStatus("Hemlig nyckel kopierad (rensas om 60s).", isError: false);
    }

    private async void OnCopyRecoveryCodesClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (_pendingRecoveryCodes is null) return;
        string text = string.Join(Environment.NewLine, _pendingRecoveryCodes);
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 60);
        ShowStatus("Återställningskoder kopierade (spara dem på säker plats!).", isError: false);
    }

    private async void OnCancelAppTotpSetupClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        _pendingTotpSecret = null;
        _pendingRecoveryCodes = null;
        AppTotpSetupPanel.IsVisible = false;
        await RefreshUiAsync();
    }

    private async void OnConfirmAppTotpSetupClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (string.IsNullOrEmpty(_pendingTotpSecret) || _pendingRecoveryCodes is null)
        {
            return;
        }

        string code = (VerifySetupCodeEntry.Text ?? string.Empty).Trim();
        if (!_totp.VerifyCode(_pendingTotpSecret, code))
        {
            ShowStatus("Koden stämde inte. Kontrollera koden i Google Authenticator och försök igen.", isError: true);
            return;
        }

        await _session.EnableAppTotpAsync(_pendingTotpSecret, _pendingRecoveryCodes);
        _pendingTotpSecret = null;
        _pendingRecoveryCodes = null;
        AppTotpSetupPanel.IsVisible = false;
        ShowStatus("Google Authenticator är nu aktiverat för inloggning!", isError: false);
        await RefreshUiAsync();
    }

    private void OnAutoLockPickerChanged(object? sender, EventArgs e)
    {
        if (_suppressAutoLockEvents || AutoLockPicker.SelectedIndex < 0) return;
        _autoLock.AutoLockMinutes = TimeoutOptions[AutoLockPicker.SelectedIndex].Minutes;
        ShowStatus($"Autolås satt till: {TimeoutOptions[AutoLockPicker.SelectedIndex].Label}.", isError: false);
    }

    private void OnLockOnBackgroundToggled(object? sender, ToggledEventArgs e)
    {
        if (_suppressAutoLockEvents) return;
        _autoLock.RecordActivity();
        _autoLock.LockOnBackground = e.Value;
        ShowStatus(e.Value ? "Låser nu automatiskt vid bakgrund/minimering." : "Låser inte omedelbart vid minimering.", isError: false);
    }

    private async void OnBiometricToggleClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        try
        {
            if (_isEnrolled)
            {
                await _session.DisableBiometricsAsync();
                ShowStatus($"{_biometrics.ProviderDisplayName} inaktiverat.", isError: false);
            }
            else
            {
                await _session.EnableBiometricsAsync();
                ShowStatus($"{_biometrics.ProviderDisplayName} aktiverat!", isError: false);
            }

            await RefreshUiAsync();
        }
        catch (Exception ex)
        {
            ShowStatus(ex.Message, isError: true);
        }
    }

    private async void OnChangePasswordClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string next = NewPasswordEntry.Text ?? string.Empty;
        string confirm = ConfirmNewPasswordEntry.Text ?? string.Empty;

        if (next.Length < 8)
        {
            ShowStatus("Nytt lösenord måste vara minst 8 tecken.", isError: true);
            return;
        }

        if (!string.Equals(next, confirm, StringComparison.Ordinal))
        {
            ShowStatus("Lösenorden matchar inte.", isError: true);
            return;
        }

        ChangePasswordButton.IsEnabled = false;
        try
        {
            await _session.ChangeMasterPasswordAsync(next);
            NewPasswordEntry.Text = string.Empty;
            ConfirmNewPasswordEntry.Text = string.Empty;
            ShowStatus("Huvudlösenordet är uppdaterat!", isError: false);
        }
        catch (Exception ex)
        {
            ShowStatus($"Kunde inte uppdatera lösenord: {ex.Message}", isError: true);
        }
        finally
        {
            ChangePasswordButton.IsEnabled = true;
        }
    }

    private async void OnOpenSupportClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        await Shell.Current.GoToAsync(nameof(SupportPage));
    }

    private async void OnLockClicked(object? sender, EventArgs e)
    {
        _session.Lock();
        await Shell.Current.GoToAsync("//UnlockPage");
    }

    private void ShowStatus(string message, bool isError)
    {
        StatusLabel.TextColor = (Color)Application.Current!.Resources[isError ? "Danger" : "PrimaryDark"];
        StatusLabel.Text = message;
        StatusLabel.IsVisible = true;
    }
}
