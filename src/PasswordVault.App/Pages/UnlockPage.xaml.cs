using PasswordVault.App.Services;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Pages;

public partial class UnlockPage : ContentPage
{
    private readonly VaultSessionService _session;
    private readonly IBiometricVaultService _biometrics;
    private readonly PasswordGeneratorService _generator;
    private readonly LocalizationService _loc;
    private bool _isBusy;
    private bool _triedAutoBiometric;
    private int _failedPasswordAttempts;
    private DateTimeOffset _cooldownUntilUtc = DateTimeOffset.MinValue;
    private string? _selectedColdKeyPath;
    private byte[]? _selectedColdKeyBytes;

    public UnlockPage(
        VaultSessionService session,
        IBiometricVaultService biometrics,
        PasswordGeneratorService generator,
        LocalizationService loc)
    {
        InitializeComponent();
        _session = session;
        _biometrics = biometrics;
        _generator = generator;
        _loc = loc;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        ApplyLocalization();
        await RefreshModeAsync();
    }

    private void ApplyLocalization()
    {
        LangToggleButton.Text = $"🌐 {_loc.CurrentLanguage.ToUpperInvariant()}";
        SubtitleLabel.Text = _loc.T("UnlockHeroTag");
        UnlockEyebrowLabel.Text = _loc.T("UnlockEyebrow");
        UnlockWelcomeLabel.Text = _loc.T("UnlockWelcome");
        UnlockPasswordEntry.Placeholder = _loc.T("MasterPasswordPlaceholder");
        UnlockRevealButton.Text = UnlockPasswordEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
        UnlockButton.Text = _loc.T("UnlockBtn");
        RestoreBackupButton.Text = _loc.T("RestoreBakBtn");

        Step2BadgeLabel.Text = _loc.T("Step2Badge");
        Step2TitleLabel.Text = _loc.T("Step2Title");
        Step2HintLabel.Text = _loc.T("Step2Hint");
        AppTotpCodeEntry.Placeholder = _loc.T("Step2Placeholder");
        VerifyAppTotpButton.Text = _loc.T("VerifyOpenBtn");
        CancelTotpButton.Text = _loc.T("Cancel");

        NewVaultEyebrowLabel.Text = _loc.T("NewVaultEyebrow");
        NewVaultTitleLabel.Text = _loc.T("NewVaultTitle");
        NewVaultHintLabel.Text = _loc.T("NewVaultHint");
        CreatePasswordEntry.Placeholder = _loc.T("Min8Placeholder");
        CreateRevealButton.Text = CreatePasswordEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
        ConfirmPasswordEntry.Placeholder = _loc.T("ConfirmPasswordPlaceholder");
        CreateVaultButton.Text = _loc.T("CreateVaultBtn");

        HaveVaultElsewhereLabel.Text = _session.VaultExists
            ? _loc.T("ForgotUseColdKeyHint")
            : _loc.T("HaveVaultElsewhere");
        FetchWifiButton.Text = _loc.T("FetchWifiBtn");
        ColdKeyUnlockButton.Text = _loc.T("ColdKeyUnlockBtn");

        ColdKeyPanelBadgeLabel.Text = _loc.T("ColdKeyPanelBadge");
        ColdKeyPanelTitleLabel.Text = _loc.T("ColdKeyPanelTitle");
        ColdKeyPanelHintLabel.Text = _loc.T("ColdKeyPanelHint");
#if ANDROID
        ColdKeyPickFileButton.Text = _loc.T("ColdKeyPickFileMobileBtn");
        ColdKeyDetectUsbButton.IsVisible = false;
        Grid.SetColumnSpan(ColdKeyPickFileButton, 2);
#else
        ColdKeyPickFileButton.Text = _loc.T("ColdKeyPickFileBtn");
        ColdKeyDetectUsbButton.Text = _loc.T("ColdKeyDetectUsbBtn");
        ColdKeyDetectUsbButton.IsVisible = true;
        Grid.SetColumnSpan(ColdKeyPickFileButton, 1);
#endif
        ColdKeyPaperEntry.Placeholder = _loc.T("ColdKeyPaperPlaceholder");
        ColdKeyNewPasswordEntry.Placeholder = _loc.T("Min8Placeholder");
        ColdKeyConfirmPasswordEntry.Placeholder = _loc.T("ConfirmPasswordPlaceholder");
        ColdKeyRestoreConfirmButton.Text = _loc.T("ColdKeyRestoreConfirmBtn");
        CancelColdKeyRestoreButton.Text = _loc.T("Cancel");
        if (string.IsNullOrEmpty(_selectedColdKeyPath) && _selectedColdKeyBytes is null)
        {
            ColdKeyFileStatusLabel.Text = _loc.T("ColdKeyNoFilePicked");
            ColdKeyFileStatusBorder.Stroke = (Color)Application.Current!.Resources["VaultBorder"];
        }

        string providerName = GetLocalizedBiometricName();
        BiometricUnlockButton.Text = _loc.T("UnlockBiometricPrefix") + providerName;
        EnableBiometricsLabel.Text = _loc.T("EnableBioPrefix") + providerName;
    }

    private string GetLocalizedBiometricName()
    {
#if ANDROID
        return _loc.T("ProviderFingerprint");
#else
        return _loc.T("ProviderWindowsHello");
#endif
    }

    private async void OnToggleLanguageClicked(object? sender, EventArgs e)
    {
        string[] labels = LocalizationService.SupportedOptions.Select(o => o.DisplayName).ToArray();
        string chosen = await DisplayActionSheetAsync(_loc.T("LanguageSection"), _loc.T("Cancel"), null, labels);
        if (string.IsNullOrEmpty(chosen)) return;

        LanguageOption? opt = LocalizationService.SupportedOptions
            .FirstOrDefault(o => string.Equals(o.DisplayName, chosen, StringComparison.Ordinal));
        if (opt is null) return;

        _loc.SetLanguagePreference(opt.Code);
        ApplyLocalization();
    }

    private async Task RefreshModeAsync()
    {
        StatusLabel.IsVisible = false;
        UnlockPasswordEntry.Text = string.Empty;
        CreatePasswordEntry.Text = string.Empty;
        ConfirmPasswordEntry.Text = string.Empty;
        AppTotpCodeEntry.Text = string.Empty;
        CreateStrengthBox.IsVisible = false;

        bool awaitingTotp = _session.IsAwaitingAppTotp;
        bool vaultExists = _session.VaultExists;

        AppTotpPanel.IsVisible = awaitingTotp;
        ColdKeyRestorePanel.IsVisible = false;
        UnlockPanel.IsVisible = vaultExists && !awaitingTotp;
        CreatePanel.IsVisible = !vaultExists;
        InitialImportCard.IsVisible = !awaitingTotp;
        FetchWifiButton.IsVisible = !vaultExists;
        Grid.SetColumn(ColdKeyUnlockButton, vaultExists ? 0 : 1);
        Grid.SetColumnSpan(ColdKeyUnlockButton, vaultExists ? 2 : 1);
        HaveVaultElsewhereLabel.Text = vaultExists
            ? _loc.T("ForgotUseColdKeyHint")
            : _loc.T("HaveVaultElsewhere");

        if (awaitingTotp)
        {
            SubtitleLabel.Text = _loc.T("Step2Title");
            AppTotpCodeEntry.Focus();
            return;
        }

        bool bioAvailable = await _biometrics.IsAvailableAsync();
        bool bioEnrolled = vaultExists && bioAvailable && await _biometrics.IsEnrolledAsync();

        string providerName = GetLocalizedBiometricName();
        BiometricUnlockButton.IsVisible = bioEnrolled;
        BiometricUnlockButton.Text = _loc.T("UnlockBiometricPrefix") + providerName;
        RestoreBackupButton.IsVisible = false;

        EnableBiometricsRow.IsVisible = !vaultExists && bioAvailable;
        EnableBiometricsLabel.Text = _loc.T("EnableBioPrefix") + providerName;

        SubtitleLabel.Text = _loc.T("UnlockHeroTag");

        if (!OperatingSystem.IsAndroid() && vaultExists && bioEnrolled && !_triedAutoBiometric)
        {
            _triedAutoBiometric = true;
            await TryUnlockWithBiometricsAsync();
        }
    }

    private void OnToggleUnlockRevealClicked(object? sender, EventArgs e)
    {
        UnlockPasswordEntry.IsPassword = !UnlockPasswordEntry.IsPassword;
        UnlockRevealButton.Text = UnlockPasswordEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private void OnToggleCreateRevealClicked(object? sender, EventArgs e)
    {
        bool show = CreatePasswordEntry.IsPassword;
        CreatePasswordEntry.IsPassword = !show;
        ConfirmPasswordEntry.IsPassword = !show;
        CreateRevealButton.Text = CreatePasswordEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private void OnCreatePasswordTextChanged(object? sender, TextChangedEventArgs e)
    {
        string text = e.NewTextValue ?? string.Empty;
        if (string.IsNullOrEmpty(text))
        {
            CreateStrengthBox.IsVisible = false;
            return;
        }

        PasswordStrengthResult strength = _generator.EstimateStrength(text);
        CreateStrengthBox.IsVisible = true;
        CreateStrengthBar.Progress = strength.Score / 100.0;
        CreateStrengthBar.ProgressColor = strength.Score < 40
            ? (Color)Application.Current!.Resources["Danger"]
            : strength.Score < 65
                ? (Color)Application.Current!.Resources["Warning"]
                : (Color)Application.Current!.Resources["Success"];
        CreateStrengthLabel.Text = _loc.T("StrengthPrefix") + strength.Label;
    }

    private async void OnUnlockClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;

        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now < _cooldownUntilUtc)
        {
            int waitSecs = (int)Math.Ceiling((_cooldownUntilUtc - now).TotalSeconds);
            ShowError(_loc.Format("ErrCooldown", waitSecs));
            return;
        }

        string password = UnlockPasswordEntry.Text ?? string.Empty;
        if (string.IsNullOrEmpty(password))
        {
            ShowError(_loc.T("ErrEnterMaster"));
            return;
        }

        SetBusy(true, _loc.T("ErrUnlocking"));
        try
        {
            VaultUnlockResult result = await _session.UnlockWithPasswordAsync(password);
            UnlockPasswordEntry.Text = string.Empty;
            _failedPasswordAttempts = 0;
            _cooldownUntilUtc = DateTimeOffset.MinValue;
            RestoreBackupButton.IsVisible = false;
            await HandleUnlockResultAsync(result);
        }
        catch (Exception ex) when (ex is InvalidDataException or NotSupportedException)
        {
            ShowError(_loc.T("ErrCorrupt"));
            RestoreBackupButton.IsVisible = _session.HasBackupFile;
        }
        catch (Exception)
        {
            _failedPasswordAttempts++;
            if (_failedPasswordAttempts >= 3)
            {
                int cooldownSeconds = Math.Min(15, (int)Math.Pow(2, _failedPasswordAttempts - 2));
                _cooldownUntilUtc = DateTimeOffset.UtcNow.AddSeconds(cooldownSeconds);
                ShowError(_loc.Format("ErrCooldown", cooldownSeconds));
            }
            else
            {
                ShowError(_loc.T("ErrWrongPassword"));
            }
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnRestoreBackupClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;
        bool confirm = await DisplayAlertAsync(
            _loc.T("RestoreBakTitle"),
            _loc.T("RestoreBakMsg"),
            _loc.T("RestoreBtn"),
            _loc.T("Cancel"));
        if (!confirm) return;

        try
        {
            await _session.RestoreFromAutoBackupAsync();
            RestoreBackupButton.IsVisible = false;
            StatusLabel.TextColor = (Color)Application.Current!.Resources["PrimaryDark"];
            StatusLabel.Text = _loc.T("RestoredBakStatus");
            StatusLabel.IsVisible = true;
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnBiometricUnlockClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;
        await TryUnlockWithBiometricsAsync();
    }

    private async Task TryUnlockWithBiometricsAsync()
    {
        SetBusy(true, _loc.Format("WaitingFor", GetLocalizedBiometricName()));
        try
        {
            VaultUnlockResult result = await _session.UnlockWithBiometricsAsync();
            await HandleUnlockResultAsync(result);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
            BiometricUnlockButton.IsVisible = await _biometrics.IsEnrolledAsync();
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task HandleUnlockResultAsync(VaultUnlockResult result)
    {
        if (result == VaultUnlockResult.Unlocked)
        {
            _triedAutoBiometric = false;
            await Shell.Current.GoToAsync("//VaultListPage");
        }
        else if (result == VaultUnlockResult.RequiresGoogleAuthenticator)
        {
            StatusLabel.IsVisible = false;
            UnlockPanel.IsVisible = false;
            AppTotpPanel.IsVisible = true;
            SubtitleLabel.Text = _loc.T("Step2Title");
            AppTotpCodeEntry.Text = string.Empty;
            AppTotpCodeEntry.Focus();
        }
    }

    private async void OnVerifyAppTotpClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;

        string code = (AppTotpCodeEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(code))
        {
            ShowError(_loc.T("ErrEnterTotp"));
            return;
        }

        SetBusy(true, _loc.T("ErrUnlocking"));
        try
        {
            bool ok = await _session.VerifyAppTotpChallengeAsync(code);
            if (ok)
            {
                AppTotpCodeEntry.Text = string.Empty;
                _triedAutoBiometric = false;
                await Shell.Current.GoToAsync("//VaultListPage");
            }
            else
            {
                ShowError(_loc.T("ErrWrongTotp"));
            }
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
            await RefreshModeAsync();
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnCancelAppTotpClicked(object? sender, EventArgs e)
    {
        _session.CancelPendingAppTotp();
        _triedAutoBiometric = false;
        await RefreshModeAsync();
    }

    private async void OnCreateVaultClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;

        string password = CreatePasswordEntry.Text ?? string.Empty;
        string confirm = ConfirmPasswordEntry.Text ?? string.Empty;

        if (password.Length < 8)
        {
            ShowError(_loc.T("ErrMin8"));
            return;
        }

        if (!string.Equals(password, confirm, StringComparison.Ordinal))
        {
            ShowError(_loc.T("ErrMismatch"));
            return;
        }

        bool enableBio = EnableBiometricsRow.IsVisible && EnableBiometricsCheckBox.IsChecked;
        SetBusy(true, _loc.T("ErrCreating"));
        try
        {
            await _session.CreateVaultAsync(password, enableBio);
            CreatePasswordEntry.Text = string.Empty;
            ConfirmPasswordEntry.Text = string.Empty;
            _triedAutoBiometric = false;
            await Shell.Current.GoToAsync("//VaultListPage");
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async void OnRestoreBackupFileClicked(object? sender, EventArgs e)
    {
        if (_isBusy || _session.VaultExists) return;
        try
        {
            FileResult? picked = await FilePicker.Default.PickAsync(new PickOptions
            {
                PickerTitle = _loc.T("FetchWifiBtn"),
                FileTypes = new FilePickerFileType(new Dictionary<DevicePlatform, IEnumerable<string>>
                {
                    { DevicePlatform.WinUI, new[] { ".vaultiq", ".pvalv" } },
                    { DevicePlatform.Android, new[] { "*/*" } }
                })
            });
            if (picked is null) return;

            await _session.RestoreFromEncryptedBackupFileAsync(picked.FullPath);
            await RefreshModeAsync();
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private void OnOpenColdKeyRestoreClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;
        StatusLabel.IsVisible = false;
        UnlockPanel.IsVisible = false;
        CreatePanel.IsVisible = false;
        AppTotpPanel.IsVisible = false;
        InitialImportCard.IsVisible = false;
        ColdKeyRestorePanel.IsVisible = true;
        ColdKeyPaperEntry.Text = string.Empty;
        ColdKeyNewPasswordEntry.Text = string.Empty;
        ColdKeyConfirmPasswordEntry.Text = string.Empty;
        TryAutoDetectColdKeyOnUsb();
    }

    private async void OnCancelColdKeyRestoreClicked(object? sender, EventArgs e)
    {
        _selectedColdKeyPath = null;
        _selectedColdKeyBytes = null;
        await RefreshModeAsync();
    }

    private void OnDetectColdKeyUsbClicked(object? sender, EventArgs e)
    {
        TryAutoDetectColdKeyOnUsb();
    }

    private void TryAutoDetectColdKeyOnUsb()
    {
        var drives = VaultSessionService.GetRemovableUsbDrives();
        var withColdKey = drives.FirstOrDefault(d => !string.IsNullOrEmpty(d.ExistingColdFilePath));
        if (!string.IsNullOrEmpty(withColdKey.ExistingColdFilePath))
        {
            _selectedColdKeyPath = withColdKey.ExistingColdFilePath;
            _selectedColdKeyBytes = null;
            ColdKeyFileStatusLabel.Text = $"USB ({withColdKey.Label}): {Path.GetFileName(_selectedColdKeyPath)}";
            ColdKeyFileStatusLabel.TextColor = (Color)Application.Current!.Resources["SuccessGlow"];
            ColdKeyFileStatusBorder.Stroke = (Color)Application.Current!.Resources["Success"];
        }
        else if (string.IsNullOrEmpty(_selectedColdKeyPath) && _selectedColdKeyBytes is null)
        {
            ColdKeyFileStatusLabel.Text = _loc.T("ColdKeyNoFilePicked");
            ColdKeyFileStatusLabel.TextColor = (Color)Application.Current!.Resources["VaultMutedText"];
            ColdKeyFileStatusBorder.Stroke = (Color)Application.Current!.Resources["VaultBorder"];
        }
    }

    private async void OnPickColdKeyFileClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;
        try
        {
            FileResult? picked = await FilePicker.Default.PickAsync(new PickOptions
            {
                PickerTitle = _loc.T("ColdKeyPickFileBtn"),
                FileTypes = new FilePickerFileType(new Dictionary<DevicePlatform, IEnumerable<string>>
                {
                    { DevicePlatform.WinUI, new[] { ColdKeyService.ColdFileExtension } },
                    { DevicePlatform.Android, new[] { "*/*" } }
                })
            });

            if (picked is null) return;

            await using Stream stream = await picked.OpenReadAsync();
            using var ms = new MemoryStream();
            await stream.CopyToAsync(ms);
            _selectedColdKeyBytes = ms.ToArray();
            _selectedColdKeyPath = picked.FullPath;
            ColdKeyFileStatusLabel.Text = $"✓ {picked.FileName}";
            ColdKeyFileStatusLabel.TextColor = (Color)Application.Current!.Resources["SuccessGlow"];
            ColdKeyFileStatusBorder.Stroke = (Color)Application.Current!.Resources["Success"];
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
    }

    private async void OnConfirmColdKeyRestoreClicked(object? sender, EventArgs e)
    {
        if (_isBusy) return;

        bool hasBytes = _selectedColdKeyBytes is { Length: > 0 };
        bool hasFile = !string.IsNullOrWhiteSpace(_selectedColdKeyPath) && File.Exists(_selectedColdKeyPath);
        if (!hasBytes && !hasFile)
        {
            ShowError(_loc.T("ColdKeyNoFilePicked"));
            return;
        }

        string paperCode = ColdKeyPaperEntry.Text ?? string.Empty;
        if (ColdKeyService.NormalizePaperCode(paperCode).Length < 12)
        {
            ShowError(_loc.T("ColdKeyPaperPlaceholder"));
            return;
        }

        string newPassword = ColdKeyNewPasswordEntry.Text ?? string.Empty;
        string confirm = ColdKeyConfirmPasswordEntry.Text ?? string.Empty;
        if (newPassword.Length < 8)
        {
            ShowError(_loc.T("ErrMin8"));
            return;
        }
        if (!string.Equals(newPassword, confirm, StringComparison.Ordinal))
        {
            ShowError(_loc.T("ErrMismatch"));
            return;
        }

        SetBusy(true, _loc.T("ColdKeyRestoring"));
        try
        {
            bool enableBio = await _biometrics.IsAvailableAsync();
            if (hasBytes)
            {
                await _session.RestoreFromColdKeyBytesAsync(_selectedColdKeyBytes!, paperCode, newPassword, enableBio);
            }
            else
            {
                await _session.RestoreFromColdKeyAsync(_selectedColdKeyPath!, paperCode, newPassword, enableBio);
            }

            ColdKeyPaperEntry.Text = string.Empty;
            ColdKeyNewPasswordEntry.Text = string.Empty;
            ColdKeyConfirmPasswordEntry.Text = string.Empty;
            _selectedColdKeyPath = null;
            _selectedColdKeyBytes = null;
            _triedAutoBiometric = false;
            await Shell.Current.GoToAsync("//VaultListPage");
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool busy, string? message = null)
    {
        _isBusy = busy;
        BusyIndicator.IsVisible = busy;
        BusyIndicator.IsRunning = busy;
        UnlockButton.IsEnabled = !busy;
        BiometricUnlockButton.IsEnabled = !busy;
        VerifyAppTotpButton.IsEnabled = !busy;
        CreateVaultButton.IsEnabled = !busy;

        if (busy && !string.IsNullOrEmpty(message))
        {
            StatusLabel.TextColor = (Color)Application.Current!.Resources["VaultMutedText"];
            StatusLabel.Text = message;
            StatusLabel.IsVisible = true;
        }
    }

    private void ShowError(string message)
    {
        StatusLabel.TextColor = (Color)Application.Current!.Resources["Danger"];
        StatusLabel.Text = message;
        StatusLabel.IsVisible = true;
    }
}
