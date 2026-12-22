using PasswordVault.App.Services;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Pages;

[QueryProperty(nameof(EntryIdString), "entryId")]
public partial class EntryDetailPage : ContentPage
{
    private readonly VaultSessionService _session;
    private readonly PasswordSelectionService _passwordSelection;
    private readonly TotpService _totp;
    private readonly InactivityAutoLockService _autoLock;
    private readonly LocalizationService _loc;
    private readonly IDispatcherTimer _totpTimer;

    private Guid? _entryId;
    private bool _loaded;
    private VaultEntryType _selectedType = VaultEntryType.Login;
    private int _totpDigits = 6;
    private int _totpPeriod = 30;
    private string _totpAlgorithm = "SHA1";

    public EntryDetailPage(
        VaultSessionService session,
        PasswordSelectionService passwordSelection,
        TotpService totp,
        InactivityAutoLockService autoLock,
        LocalizationService loc)
    {
        InitializeComponent();
        _session = session;
        _passwordSelection = passwordSelection;
        _totp = totp;
        _autoLock = autoLock;
        _loc = loc;

        _totpTimer = Dispatcher.CreateTimer();
        _totpTimer.Interval = TimeSpan.FromSeconds(1);
        _totpTimer.Tick += (_, _) => UpdateTotpPreview();
    }

    public string? EntryIdString
    {
        set
        {
            if (Guid.TryParse(value, out Guid parsed))
            {
                _entryId = parsed;
            }
        }
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        _autoLock.RecordActivity();
        _totpTimer.Start();

        if (!_entryId.HasValue)
        {
            Title = _loc.T("NewEntryTitle");
        }
        ApplyLocalization();

        if (_loaded) return;
        _loaded = true;

        if (_entryId.HasValue)
        {
            VaultEntry? existing = _session.GetEntryById(_entryId.Value);
            if (existing is not null)
            {
                _selectedType = existing.EntryType;
                Title = existing.Title;
                TitleEntry.Text = existing.Title;
                UsernameEntry.Text = existing.Username;
                PasswordEntry.Text = existing.Password;
                UrlEntry.Text = existing.Url;
                CardHolderEntry.Text = existing.CardHolderName;
                CardNumberEntry.Text = existing.CardNumber;
                CardExpiryEntry.Text = existing.CardExpiry;
                CardCvvEntry.Text = existing.CardCvv;
                CardPinEntry.Text = existing.CardPin;
                CategoryEntry.Text = existing.Category;
                TagsEntry.Text = string.Join(", ", existing.Tags);
                FavoriteSwitch.IsToggled = existing.IsFavorite;
                NotesEditor.Text = existing.Notes;

                _totpDigits = existing.TotpDigits;
                _totpPeriod = existing.TotpPeriodSeconds;
                _totpAlgorithm = existing.TotpAlgorithm;
                TotpSecretEntry.Text = existing.TotpSecret;

                CreatedLabel.Text = $"{_loc.T("CreatedPrefix")}{existing.CreatedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}";
                UpdatedLabel.Text = $"{_loc.T("UpdatedPrefix")}{existing.UpdatedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}";
                TimestampsCard.IsVisible = true;
                DeleteButton.IsVisible = true;
                ApplyEntryTypeUi();
                PopulatePasswordHistory(existing.PasswordHistory);
                UpdateTotpPreview();
                return;
            }
        }

        Title = _loc.T("NewEntryTitle");
        TimestampsCard.IsVisible = false;
        DeleteButton.IsVisible = false;
        ApplyEntryTypeUi();
        UpdateTotpPreview();
    }

    private void ApplyLocalization()
    {
        EntryTypeLabel.Text = _loc.T("EntryTypeLabel");
        TypeLoginButton.Text = _loc.T("TypeLoginBtn");
        TypeCardButton.Text = _loc.T("TypeCardBtn");
        TypeNoteButton.Text = _loc.T("TypeNoteBtn");
        TitleFieldLabel.Text = _loc.T("TitleLabel");
        TitleEntry.Placeholder = _loc.T("TitlePlaceholder");
        FavoriteFieldLabel.Text = _loc.T("FavoriteLabel");
        UsernameFieldLabel.Text = _loc.T("UsernameLabel");
        PasswordFieldLabel.Text = _loc.T("PasswordLabel");
        UrlFieldLabel.Text = _loc.T("UrlLabel");
        CardHolderFieldLabel.Text = _loc.T("CardHolderLabel");
        CardHolderEntry.Placeholder = _loc.T("CardHolderPlaceholder");
        CardNumberFieldLabel.Text = _loc.T("CardNumberLabel");
        CardNumberEntry.Placeholder = _loc.T("CardNumberPlaceholder");
        CardExpiryFieldLabel.Text = _loc.T("CardExpiryLabel");
        CardExpiryEntry.Placeholder = _loc.T("CardExpiryPlaceholder");
        CardCvvFieldLabel.Text = _loc.T("CardCvvLabel");
        CardCvvEntry.Placeholder = _loc.T("CardCvvPlaceholder");
        CardPinFieldLabel.Text = _loc.T("CardPinLabel");
        CardPinEntry.Placeholder = _loc.T("CardPinPlaceholder");
        NotesFieldLabel.Text = _loc.T("NotesLabel");
        NotesEditor.Placeholder = _loc.T("NotesPlaceholder");
        CopyNotesButton.Text = _loc.T("NotesCopyBtn");
        DeleteButton.Text = _loc.T("DeleteEntryBtn");
    }

    private void OnEntryTypeClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (ReferenceEquals(sender, TypeCardButton))
        {
            _selectedType = VaultEntryType.Card;
        }
        else if (ReferenceEquals(sender, TypeNoteButton))
        {
            _selectedType = VaultEntryType.SecureNote;
        }
        else
        {
            _selectedType = VaultEntryType.Login;
        }

        ApplyEntryTypeUi();
    }

    private void ApplyEntryTypeUi()
    {
        var primary = (Color)Application.Current!.Resources["Primary"];
        var surfaceAlt = (Color)Application.Current!.Resources["VaultSurfaceAlt"];
        var border = (Color)Application.Current!.Resources["VaultBorderStrong"];
        var textColor = (Color)Application.Current!.Resources["VaultText"];

        static void StyleSegment(Button btn, bool active, Color primary, Color surfaceAlt, Color border, Color textColor)
        {
            btn.BackgroundColor = active ? primary : surfaceAlt;
            btn.TextColor = active ? Colors.White : textColor;
            btn.BorderColor = active ? primary : border;
            btn.BorderWidth = 1;
            btn.FontAttributes = active ? FontAttributes.Bold : FontAttributes.None;
        }

        StyleSegment(TypeLoginButton, _selectedType == VaultEntryType.Login, primary, surfaceAlt, border, textColor);
        StyleSegment(TypeCardButton, _selectedType == VaultEntryType.Card, primary, surfaceAlt, border, textColor);
        StyleSegment(TypeNoteButton, _selectedType == VaultEntryType.SecureNote, primary, surfaceAlt, border, textColor);

        bool isLogin = _selectedType == VaultEntryType.Login;
        bool isCard = _selectedType == VaultEntryType.Card;
        bool isNote = _selectedType == VaultEntryType.SecureNote;

        LoginFieldsLayout.IsVisible = isLogin;
        TotpSectionCard.IsVisible = isLogin;
        CardFieldsLayout.IsVisible = isCard;
        NotesEditor.HeightRequest = isNote ? 200 : 110;
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _totpTimer.Stop();
    }

    private async void OnOpenUrlClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string rawUrl = (UrlEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(rawUrl))
        {
            ShowStatus("Ingen webbadress att öppna.");
            return;
        }

        if (!rawUrl.Contains("://", StringComparison.Ordinal))
        {
            rawUrl = "https://" + rawUrl;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            await DisplayAlertAsync("Ogiltig adress", "Endast vanliga webbadresser (http:// eller https://) kan öppnas av säkerhetsskäl.", "OK");
            return;
        }

        await Launcher.Default.OpenAsync(uri);
    }

    private void PopulatePasswordHistory(IReadOnlyList<PasswordHistoryItem> history)
    {
        HistoryItemsLayout.Children.Clear();
        if (history.Count == 0)
        {
            HistoryCard.IsVisible = false;
            return;
        }

        HistoryCard.IsVisible = true;
        var surfaceAlt = (Color)Application.Current!.Resources["VaultSurfaceAlt"];
        var textColor = (Color)Application.Current!.Resources["VaultText"];
        var mutedColor = (Color)Application.Current!.Resources["VaultMutedText"];
        var primary = (Color)Application.Current!.Resources["Primary"];
        var primaryText = (Color)Application.Current!.Resources["PrimaryDarkText"];

        foreach (PasswordHistoryItem item in history)
        {
            bool revealed = false;
            var pwLabel = new Label
            {
                Text = "••••••••••••",
                FontSize = 13,
                TextColor = textColor,
                VerticalOptions = LayoutOptions.Center
            };
            var dateLabel = new Label
            {
                Text = item.ChangedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
                FontSize = 11,
                TextColor = mutedColor
            };

            var showBtn = new Button
            {
                Text = "Visa",
                FontSize = 11,
                Padding = new Thickness(8, 2),
                HeightRequest = 28,
                CornerRadius = 6,
                BackgroundColor = surfaceAlt,
                TextColor = textColor
            };
            showBtn.Clicked += (_, _) =>
            {
                _autoLock.RecordActivity();
                revealed = !revealed;
                pwLabel.Text = revealed ? item.Password : "••••••••••••";
                showBtn.Text = revealed ? "Dölj" : "Visa";
            };

            var copyBtn = new Button
            {
                Text = _loc.T("Copy"),
                FontSize = 11,
                Padding = new Thickness(8, 2),
                HeightRequest = 28,
                CornerRadius = 6,
                BackgroundColor = primary,
                TextColor = primaryText,
                FontAttributes = FontAttributes.Bold
            };
            copyBtn.Clicked += async (_, _) =>
            {
                _autoLock.RecordActivity();
                await ClipboardHelper.CopyWithAutoClearAsync(item.Password, isSensitive: true, clearAfterSeconds: 30);
                ShowStatus("Tidigare lösenord kopierat (rensas om 30s).");
            };

            var restoreBtn = new Button
            {
                Text = _loc.T("RestoreHistoryBtn"),
                FontSize = 11,
                Padding = new Thickness(8, 2),
                HeightRequest = 28,
                CornerRadius = 6,
                BackgroundColor = surfaceAlt,
                TextColor = textColor
            };
            restoreBtn.Clicked += (_, _) =>
            {
                _autoLock.RecordActivity();
                PasswordEntry.Text = item.Password;
                PasswordEntry.IsPassword = false;
                ToggleRevealButton.Text = _loc.T("Hide");
                ShowStatus(_loc.T("RestoredHistoryStatus"));
            };

            var grid = new Grid
            {
                ColumnDefinitions =
                {
                    new ColumnDefinition(GridLength.Star),
                    new ColumnDefinition(GridLength.Auto),
                    new ColumnDefinition(GridLength.Auto),
                    new ColumnDefinition(GridLength.Auto)
                },
                ColumnSpacing = 6
            };

            var leftStack = new VerticalStackLayout { Spacing = 2 };
            leftStack.Children.Add(pwLabel);
            leftStack.Children.Add(dateLabel);

            grid.Add(leftStack, 0, 0);
            grid.Add(showBtn, 1, 0);
            grid.Add(copyBtn, 2, 0);
            grid.Add(restoreBtn, 3, 0);

            HistoryItemsLayout.Children.Add(new Border
            {
                BackgroundColor = surfaceAlt,
                StrokeThickness = 0,
                Padding = new Thickness(10, 8),
                Content = grid
            });
        }
    }

    private void OnToggleRevealClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        PasswordEntry.IsPassword = !PasswordEntry.IsPassword;
        ToggleRevealButton.Text = PasswordEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private void OnToggleCardNumberRevealClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        CardNumberEntry.IsPassword = !CardNumberEntry.IsPassword;
        ToggleCardNumberRevealButton.Text = CardNumberEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private void OnToggleCardCvvRevealClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        CardCvvEntry.IsPassword = !CardCvvEntry.IsPassword;
        ToggleCardCvvRevealButton.Text = CardCvvEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private void OnToggleCardPinRevealClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        CardPinEntry.IsPassword = !CardPinEntry.IsPassword;
        ToggleCardPinRevealButton.Text = CardPinEntry.IsPassword ? _loc.T("Show") : _loc.T("Hide");
    }

    private async void OnCopyCardNumberClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = CardNumberEntry.Text ?? string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 30);
        ShowStatus(_loc.T("CopiedCardNum"));
    }

    private async void OnCopyCardCvvClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = CardCvvEntry.Text ?? string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 30);
        ShowStatus(_loc.T("CopiedCardCvv"));
    }

    private async void OnCopyCardPinClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = CardPinEntry.Text ?? string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 30);
        ShowStatus(_loc.T("CopiedPass"));
    }

    private async void OnCopyNotesClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = NotesEditor.Text ?? string.Empty;
        if (string.IsNullOrWhiteSpace(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 30);
        ShowStatus(_loc.T("CopiedNote"));
    }

    private void OnCategoryQuickPick(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (sender is Button btn)
        {
            CategoryEntry.Text = btn.Text;
        }
    }

    private async void OnCopyUsernameClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = UsernameEntry.Text ?? string.Empty;
        if (string.IsNullOrEmpty(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: false);
        ShowStatus("Användarnamn kopierat.");
    }

    private async void OnCopyPasswordClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string text = PasswordEntry.Text ?? string.Empty;
        if (string.IsNullOrEmpty(text)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(text, isSensitive: true, clearAfterSeconds: 30);
        ShowStatus("Lösenord kopierat (rensas automatiskt om 30s).");
    }

    private async void OnGeneratePasswordClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        _passwordSelection.OnPasswordSelected = generated =>
        {
            MainThread.BeginInvokeOnMainThread(() =>
            {
                PasswordEntry.Text = generated;
                PasswordEntry.IsPassword = false;
                ToggleRevealButton.Text = "Dölj";
            });
        };

        await Shell.Current.GoToAsync(nameof(PasswordGeneratorPage));
    }

    private void OnTotpInputChanged(object? sender, TextChangedEventArgs e)
    {
        _autoLock.RecordActivity();
        string raw = (TotpSecretEntry.Text ?? string.Empty).Trim();

        if (raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                ParsedTotpConfig parsed = _totp.ParseOtpAuthUri(raw);
                _totpDigits = parsed.Digits;
                _totpPeriod = parsed.PeriodSeconds;
                _totpAlgorithm = parsed.Algorithm;

                if (string.IsNullOrWhiteSpace(TitleEntry.Text) && !string.IsNullOrWhiteSpace(parsed.Issuer))
                {
                    TitleEntry.Text = parsed.Issuer;
                }

                if (string.IsNullOrWhiteSpace(UsernameEntry.Text) && !string.IsNullOrWhiteSpace(parsed.Account))
                {
                    UsernameEntry.Text = parsed.Account;
                }

                TotpSecretEntry.Text = parsed.NormalizedBase32Secret;
            }
            catch (Exception ex)
            {
                TotpMetaLabel.Text = ex.Message;
                TotpMetaLabel.IsVisible = true;
                TotpPreviewCard.IsVisible = false;
                return;
            }
        }

        UpdateTotpPreview();
    }

    private void UpdateTotpPreview()
    {
        string raw = (TotpSecretEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw))
        {
            TotpPreviewCard.IsVisible = false;
            TotpMetaLabel.IsVisible = false;
            return;
        }

        try
        {
            ParsedTotpConfig parsed = _totp.ParseInput(raw);
            int digits = raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) ? parsed.Digits : _totpDigits;
            int period = raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) ? parsed.PeriodSeconds : _totpPeriod;
            string algorithm = raw.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase) ? parsed.Algorithm : _totpAlgorithm;

            TotpCodeResult res = _totp.GenerateCode(parsed.NormalizedBase32Secret, DateTimeOffset.UtcNow, digits, period, algorithm);
            TotpPreviewCodeLabel.Text = res.FormattedCode;
            TotpPreviewCountdownLabel.Text = $"{res.SecondsRemaining}s / {res.PeriodSeconds}s";
            TotpPreviewProgress.Progress = res.SecondsRemaining / (double)res.PeriodSeconds;
            TotpMetaLabel.Text = $"Format: {digits} siffror • {period}s • {algorithm} (Google Authenticator-kompatibel)";
            TotpMetaLabel.IsVisible = true;
            TotpPreviewCard.IsVisible = true;
        }
        catch (Exception ex)
        {
            TotpPreviewCard.IsVisible = false;
            TotpMetaLabel.Text = ex.Message;
            TotpMetaLabel.IsVisible = true;
        }
    }

    private async void OnCopyTotpClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string raw = (TotpSecretEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw)) return;

        try
        {
            TotpCodeResult res = _totp.GenerateCode(raw, DateTimeOffset.UtcNow, _totpDigits, _totpPeriod, _totpAlgorithm);
            await ClipboardHelper.CopyWithAutoClearAsync(res.Code, isSensitive: true, clearAfterSeconds: 30);
            ShowStatus($"2FA-kod {res.FormattedCode} kopierad (rensas om 30s).");
        }
        catch (Exception ex)
        {
            ShowStatus(ex.Message);
        }
    }

    private async void OnCopyOtpAuthUriClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string raw = (TotpSecretEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw)) return;

        try
        {
            ParsedTotpConfig parsed = _totp.ParseInput(raw);
            string uri = _totp.BuildOtpAuthUri(
                TitleEntry.Text ?? "Vaultiq",
                UsernameEntry.Text ?? "konto",
                parsed.NormalizedBase32Secret,
                _totpDigits,
                _totpPeriod,
                _totpAlgorithm);

            await ClipboardHelper.CopyWithAutoClearAsync(uri, isSensitive: true, clearAfterSeconds: 30);
            ShowStatus("otpauth://-länk kopierad (rensas om 30s).");
        }
        catch (Exception ex)
        {
            ShowStatus(ex.Message);
        }
    }

    private async void OnSaveClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        string title = (TitleEntry.Text ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(title))
        {
            await DisplayAlertAsync("Titel saknas", "Ange minst en titel för posten.", "OK");
            return;
        }

        string totpInput = (TotpSecretEntry.Text ?? string.Empty).Trim();
        string normalizedSecret = string.Empty;
        if (!string.IsNullOrEmpty(totpInput))
        {
            try
            {
                ParsedTotpConfig parsed = _totp.ParseInput(totpInput);
                normalizedSecret = parsed.NormalizedBase32Secret;
                if (totpInput.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
                {
                    _totpDigits = parsed.Digits;
                    _totpPeriod = parsed.PeriodSeconds;
                    _totpAlgorithm = parsed.Algorithm;
                }
            }
            catch (Exception ex)
            {
                await DisplayAlertAsync("Ogiltig 2FA-nyckel", ex.Message, "OK");
                return;
            }
        }

        List<string> tags = (TagsEntry.Text ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var entry = new VaultEntry
        {
            Id = _entryId ?? Guid.NewGuid(),
            EntryType = _selectedType,
            Title = title,
            Username = _selectedType == VaultEntryType.Login ? (UsernameEntry.Text ?? string.Empty).Trim() : string.Empty,
            Password = _selectedType == VaultEntryType.Login ? (PasswordEntry.Text ?? string.Empty) : string.Empty,
            Url = _selectedType == VaultEntryType.Login ? (UrlEntry.Text ?? string.Empty).Trim() : string.Empty,
            CardHolderName = _selectedType == VaultEntryType.Card ? (CardHolderEntry.Text ?? string.Empty).Trim() : string.Empty,
            CardNumber = _selectedType == VaultEntryType.Card ? (CardNumberEntry.Text ?? string.Empty).Trim() : string.Empty,
            CardExpiry = _selectedType == VaultEntryType.Card ? (CardExpiryEntry.Text ?? string.Empty).Trim() : string.Empty,
            CardCvv = _selectedType == VaultEntryType.Card ? (CardCvvEntry.Text ?? string.Empty).Trim() : string.Empty,
            CardPin = _selectedType == VaultEntryType.Card ? (CardPinEntry.Text ?? string.Empty).Trim() : string.Empty,
            Category = (CategoryEntry.Text ?? string.Empty).Trim(),
            Tags = tags,
            IsFavorite = FavoriteSwitch.IsToggled,
            TotpSecret = _selectedType == VaultEntryType.Login ? normalizedSecret : string.Empty,
            TotpDigits = _totpDigits,
            TotpPeriodSeconds = _totpPeriod,
            TotpAlgorithm = _totpAlgorithm,
            Notes = NotesEditor.Text ?? string.Empty
        };

        await _session.UpsertEntryAsync(entry);
        await Shell.Current.GoToAsync("..");
    }

    private async void OnDeleteClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (!_entryId.HasValue) return;

        bool confirm = await DisplayAlertAsync(
            "Ta bort post?",
            "Posten tas bort från valvet (och markeras som raderad vid nästa Wi-Fi-synk).",
            "Ta bort",
            "Avbryt");

        if (!confirm) return;

        await _session.DeleteEntryAsync(_entryId.Value);
        await Shell.Current.GoToAsync("..");
    }

    private void ShowStatus(string message)
    {
        StatusLabel.Text = message;
        StatusLabel.IsVisible = true;
    }
}
