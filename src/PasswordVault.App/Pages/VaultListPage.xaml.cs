using System.ComponentModel;
using System.Runtime.CompilerServices;
using PasswordVault.App.Services;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Pages;

public sealed class VaultEntryRow : INotifyPropertyChanged
{
    private string _totpCodeDisplay = string.Empty;
    private string _totpSecondsDisplay = string.Empty;

    public required Guid Id { get; init; }
    public required VaultEntryType EntryType { get; init; }
    public required string Title { get; init; }
    public required string SubtitleCombined { get; init; }
    public required string SecretMaskDisplay { get; init; }
    public required bool HasSecretMask { get; init; }
    public required bool IsFavorite { get; init; }
    public required string TypeBadgeText { get; init; }
    public bool HasTypeBadge => !string.IsNullOrEmpty(TypeBadgeText);
    public required string Category { get; init; }
    public required bool HasCategory { get; init; }
    public required bool HasTotp { get; init; }
    public required string TotpSecret { get; init; }
    public required int TotpDigits { get; init; }
    public required int TotpPeriodSeconds { get; init; }
    public required string TotpAlgorithm { get; init; }
    public required string PrimaryBtnText { get; init; }
    public required bool HasPrimaryBtn { get; init; }
    public required string SecondaryBtnText { get; init; }
    public required bool HasSecondaryBtn { get; init; }

    public string TotpCodeDisplay
    {
        get => _totpCodeDisplay;
        set
        {
            if (_totpCodeDisplay != value)
            {
                _totpCodeDisplay = value;
                OnPropertyChanged();
            }
        }
    }

    public string TotpSecondsDisplay
    {
        get => _totpSecondsDisplay;
        set
        {
            if (_totpSecondsDisplay != value)
            {
                _totpSecondsDisplay = value;
                OnPropertyChanged();
            }
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public partial class VaultListPage : ContentPage
{
    private const string AllFilterKey = "__ALL__";
    private const string FavoritesFilterKey = "__FAVORITES__";
    private const string LoginsFilterKey = "__TYPE_LOGIN__";
    private const string CardsFilterKey = "__TYPE_CARD__";
    private const string NotesFilterKey = "__TYPE_NOTE__";

    private readonly VaultSessionService _session;
    private readonly TotpService _totp;
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;
    private readonly KeyboardShortcutService _shortcuts;
    private readonly IDispatcherTimer _totpTimer;
    private CancellationTokenSource? _feedbackCts;
    private List<VaultEntryRow> _currentRows = [];
    private string _selectedFilterKey = AllFilterKey;

    public VaultListPage(
        VaultSessionService session,
        TotpService totp,
        LocalizationService loc,
        InactivityAutoLockService autoLock,
        KeyboardShortcutService shortcuts)
    {
        InitializeComponent();
        _session = session;
        _totp = totp;
        _loc = loc;
        _autoLock = autoLock;
        _shortcuts = shortcuts;

        _totpTimer = Dispatcher.CreateTimer();
        _totpTimer.Interval = TimeSpan.FromSeconds(1);
        _totpTimer.Tick += (_, _) => UpdateTotpDisplay();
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
        _shortcuts.ShortcutTriggered += OnShortcutTriggered;
        ApplyLocalization();
        RefreshFilterChips();
        RefreshEntries();
        _totpTimer.Start();
    }

    private void ApplyLocalization()
    {
        VaultSearchBar.Placeholder = _loc.T("SearchPlaceholder");
        EmptyAddButton.Text = _loc.T("AddFirstBtn");
        EmptySyncButton.Text = _loc.T("SyncWifiBtn");
        DesktopAddButton.Text = _loc.T("AddNewEntryDesktopBtn");
        PhoneAddButton.Text = _loc.T("AddNewEntryMobileBtn");
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _shortcuts.ShortcutTriggered -= OnShortcutTriggered;
        _totpTimer.Stop();
    }

    private void OnOpenDrawerClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (Shell.Current is not null)
        {
            Shell.Current.FlyoutIsPresented = true;
        }
    }

    private void OnShortcutTriggered(VaultShortcutAction action)
    {
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            switch (action)
            {
                case VaultShortcutAction.FocusSearch:
                    VaultSearchBar.Focus();
                    break;
                case VaultShortcutAction.QuickSearch:
                    VaultSearchBar.Text = string.Empty;
                    VaultSearchBar.Focus();
                    ShowFeedback(_loc.T("QuickSearchActive"));
                    break;
                case VaultShortcutAction.NewEntry:
                    await Shell.Current.GoToAsync(nameof(EntryDetailPage));
                    break;
                case VaultShortcutAction.LockVault:
                    _session.Lock();
                    await Shell.Current.GoToAsync("//UnlockPage");
                    break;
            }
        });
    }

    private void RefreshFilterChips()
    {
        FilterChipsLayout.Children.Clear();
        var categories = _session.GetCategories();

        if (_selectedFilterKey != AllFilterKey &&
            _selectedFilterKey != FavoritesFilterKey &&
            _selectedFilterKey != LoginsFilterKey &&
            _selectedFilterKey != CardsFilterKey &&
            _selectedFilterKey != NotesFilterKey &&
            !categories.Contains(_selectedFilterKey, StringComparer.OrdinalIgnoreCase))
        {
            _selectedFilterKey = AllFilterKey;
        }

        AddFilterChip(_loc.T("AllFilter"), AllFilterKey);
        AddFilterChip(_loc.T("FavoritesFilter"), FavoritesFilterKey);
        AddFilterChip(_loc.T("LoginsFilter"), LoginsFilterKey);
        AddFilterChip(_loc.T("CardsFilter"), CardsFilterKey);
        AddFilterChip(_loc.T("NotesFilter"), NotesFilterKey);
        foreach (string cat in categories)
        {
            AddFilterChip(cat, cat);
        }
    }

    private void AddFilterChip(string label, string key)
    {
        bool isSelected = string.Equals(_selectedFilterKey, key, StringComparison.OrdinalIgnoreCase);
        var resources = Application.Current!.Resources;
        var activeBg = (Color)resources["VaultNavActiveBg"];
        var activeBorder = (Color)resources["VaultNavActiveBorder"];
        var surface = (Color)resources["VaultSurface"];
        var text = (Color)resources["VaultText"];
        var muted = (Color)resources["VaultMutedText"];
        var border = (Color)resources["VaultBorder"];

        var btn = new Button
        {
            Text = label,
            FontSize = 12,
            Padding = new Thickness(12, 3),
            HeightRequest = 30,
            MinimumHeightRequest = 30,
            CornerRadius = 15,
            BackgroundColor = isSelected ? activeBg : surface,
            TextColor = isSelected ? text : muted,
            BorderColor = isSelected ? activeBorder : border,
            BorderWidth = 1,
            FontAttributes = isSelected ? FontAttributes.Bold : FontAttributes.None
        };

        btn.Clicked += (_, _) =>
        {
            _autoLock.RecordActivity();
            _selectedFilterKey = key;
            RefreshFilterChips();
            RefreshEntries();
        };

        FilterChipsLayout.Children.Add(btn);
    }

    private void RefreshEntries()
    {
        bool favoritesOnly = _selectedFilterKey == FavoritesFilterKey;
        VaultEntryType? typeFilter = _selectedFilterKey switch
        {
            LoginsFilterKey => VaultEntryType.Login,
            CardsFilterKey => VaultEntryType.Card,
            NotesFilterKey => VaultEntryType.SecureNote,
            _ => null
        };
        string? categoryFilter = _selectedFilterKey != AllFilterKey &&
                                 !favoritesOnly &&
                                 !typeFilter.HasValue
            ? _selectedFilterKey
            : null;

        IReadOnlyList<VaultEntry> entries = _session.GetActiveEntries(
            VaultSearchBar.Text,
            categoryFilter,
            favoritesOnly,
            typeFilter);

        string userBtn = _loc.T("UserBtn");
        string passBtn = _loc.T("PassBtn");
        string cardNumBtn = _loc.T("CardNumBtn");
        string cardCvvBtn = _loc.T("CardCvvBtn");
        string copyNoteBtn = _loc.T("CopyNoteBtn");
        string cardBadge = _loc.T("TypeCardBtn");
        string noteBadge = _loc.T("SecureNoteBadge");
        string passwordLabel = _loc.T("PasswordLabelColon");

        _currentRows = entries.Select(e =>
        {
            string subtitleCombined = e.EntryType switch
            {
                VaultEntryType.Card => BuildCardSubtitle(e),
                VaultEntryType.SecureNote => noteBadge,
                _ => BuildLoginSubtitle(e)
            };

            string typeBadge = e.EntryType switch
            {
                VaultEntryType.Card => cardBadge,
                VaultEntryType.SecureNote => noteBadge,
                _ => string.Empty
            };

            bool hasSecret = e.EntryType == VaultEntryType.Login && !string.IsNullOrEmpty(e.Password);
            string secretMask = hasSecret ? $"{passwordLabel}  ••••••••••••••" : string.Empty;

            (string primaryText, bool hasPrimary, string secondaryText, bool hasSecondary) = e.EntryType switch
            {
                VaultEntryType.Card => (cardNumBtn, true, cardCvvBtn, true),
                VaultEntryType.SecureNote => (string.Empty, false, copyNoteBtn, true),
                _ => (userBtn, true, passBtn, true)
            };

            return new VaultEntryRow
            {
                Id = e.Id,
                EntryType = e.EntryType,
                Title = string.IsNullOrWhiteSpace(e.Title) ? "(Untitled)" : e.Title,
                SubtitleCombined = subtitleCombined,
                SecretMaskDisplay = secretMask,
                HasSecretMask = hasSecret,
                IsFavorite = e.IsFavorite,
                TypeBadgeText = typeBadge,
                Category = e.Category.Trim(),
                HasCategory = !string.IsNullOrWhiteSpace(e.Category),
                HasTotp = e.EntryType == VaultEntryType.Login && e.HasTotp,
                TotpSecret = e.TotpSecret,
                TotpDigits = e.TotpDigits,
                TotpPeriodSeconds = e.TotpPeriodSeconds,
                TotpAlgorithm = e.TotpAlgorithm,
                PrimaryBtnText = primaryText,
                HasPrimaryBtn = hasPrimary,
                SecondaryBtnText = secondaryText,
                HasSecondaryBtn = hasSecondary
            };
        }).ToList();

        UpdateTotpDisplay();
        EntriesCollection.ItemsSource = _currentRows;
        DesktopHeaderLabel.Text = _loc.Format("AllItemsHeader", _currentRows.Count);

        bool hasFilter = !string.IsNullOrWhiteSpace(VaultSearchBar.Text) || _selectedFilterKey != AllFilterKey;
        EmptyTitleLabel.Text = hasFilter ? _loc.T("EmptyNoMatchTitle") : _loc.T("EmptyTitle");
        EmptySubtitleLabel.Text = hasFilter ? _loc.T("EmptyNoMatchSubtitle") : _loc.T("EmptySubtitle");
    }

    private static string BuildLoginSubtitle(VaultEntry e)
    {
        string user = e.Username.Trim();
        string url = e.Url.Trim();
        if (!string.IsNullOrEmpty(user) && !string.IsNullOrEmpty(url))
        {
            return $"{user}  •  {url}";
        }
        if (!string.IsNullOrEmpty(user))
        {
            return user;
        }
        return string.IsNullOrEmpty(url) ? "-" : url;
    }

    private void UpdateTotpDisplay()
    {
        if (!_session.IsUnlocked || _currentRows.Count == 0)
        {
            return;
        }

        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (VaultEntryRow row in _currentRows)
        {
            if (!row.HasTotp) continue;
            try
            {
                TotpCodeResult res = _totp.GenerateCode(
                    row.TotpSecret,
                    now,
                    row.TotpDigits,
                    row.TotpPeriodSeconds,
                    row.TotpAlgorithm);
                row.TotpCodeDisplay = res.FormattedCode;
                row.TotpSecondsDisplay = $"{res.SecondsRemaining}s";
            }
            catch
            {
                row.TotpCodeDisplay = "--- ---";
                row.TotpSecondsDisplay = string.Empty;
            }
        }
    }

    private void OnSearchTextChanged(object? sender, TextChangedEventArgs e)
    {
        _autoLock.RecordActivity();
        RefreshEntries();
    }

    private async void OnAddEntryClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        await Shell.Current.GoToAsync(nameof(EntryDetailPage));
    }

    private async void OnEntryTapped(object? sender, TappedEventArgs e)
    {
        _autoLock.RecordActivity();
        if (e.Parameter is Guid id)
        {
            await Shell.Current.GoToAsync($"{nameof(EntryDetailPage)}?entryId={id}");
        }
    }

    private static string BuildCardSubtitle(VaultEntry e)
    {
        string masked = e.MaskedCardNumber;
        string exp = e.CardExpiry.Trim();
        if (!string.IsNullOrEmpty(masked) && !string.IsNullOrEmpty(exp))
        {
            return $"{masked}  •  {exp}";
        }
        if (!string.IsNullOrEmpty(masked))
        {
            return masked;
        }
        return string.IsNullOrWhiteSpace(e.CardHolderName) ? "-" : e.CardHolderName.Trim();
    }

    private async void OnCopyPrimaryClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (sender is Button { CommandParameter: Guid id })
        {
            VaultEntry? entry = _session.GetEntryById(id);
            if (entry is null) return;

            if (entry.EntryType == VaultEntryType.Card)
            {
                if (string.IsNullOrWhiteSpace(entry.CardNumber))
                {
                    ShowFeedback(_loc.T("NoCardNumCopy"));
                    return;
                }

                await ClipboardHelper.CopyWithAutoClearAsync(entry.CardNumber, isSensitive: true, clearAfterSeconds: 30);
                ShowFeedback(_loc.T("CopiedCardNum"));
                return;
            }

            if (string.IsNullOrEmpty(entry.Username))
            {
                ShowFeedback(_loc.T("NoUserCopy"));
                return;
            }

            await ClipboardHelper.CopyWithAutoClearAsync(entry.Username, isSensitive: false);
            ShowFeedback(_loc.T("CopiedUser"));
        }
    }

    private async void OnCopySecondaryClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (sender is Button { CommandParameter: Guid id })
        {
            VaultEntry? entry = _session.GetEntryById(id);
            if (entry is null) return;

            switch (entry.EntryType)
            {
                case VaultEntryType.Card:
                    if (string.IsNullOrWhiteSpace(entry.CardCvv))
                    {
                        ShowFeedback(_loc.T("NoCardCvvCopy"));
                        return;
                    }
                    await ClipboardHelper.CopyWithAutoClearAsync(entry.CardCvv, isSensitive: true, clearAfterSeconds: 30);
                    ShowFeedback(_loc.T("CopiedCardCvv"));
                    break;

                case VaultEntryType.SecureNote:
                    if (string.IsNullOrWhiteSpace(entry.Notes))
                    {
                        ShowFeedback(_loc.T("NoNoteCopy"));
                        return;
                    }
                    await ClipboardHelper.CopyWithAutoClearAsync(entry.Notes, isSensitive: true, clearAfterSeconds: 30);
                    ShowFeedback(_loc.T("CopiedNote"));
                    break;

                default:
                    if (string.IsNullOrEmpty(entry.Password))
                    {
                        ShowFeedback(_loc.T("NoPassCopy"));
                        return;
                    }
                    await ClipboardHelper.CopyWithAutoClearAsync(entry.Password, isSensitive: true, clearAfterSeconds: 30);
                    ShowFeedback(_loc.T("CopiedPass"));
                    break;
            }
        }
    }

    private async void OnCopyTotpTapped(object? sender, TappedEventArgs e)
    {
        _autoLock.RecordActivity();
        if (e.Parameter is Guid id)
        {
            VaultEntry? entry = _session.GetEntryById(id);
            if (entry is null || !entry.HasTotp) return;

            try
            {
                TotpCodeResult res = _totp.GenerateCode(
                    entry.TotpSecret,
                    DateTimeOffset.UtcNow,
                    entry.TotpDigits,
                    entry.TotpPeriodSeconds,
                    entry.TotpAlgorithm);

                await ClipboardHelper.CopyWithAutoClearAsync(res.Code, isSensitive: true, clearAfterSeconds: 30);
                ShowFeedback(_loc.Format("Copied2Fa", res.FormattedCode));
            }
            catch
            {
                ShowFeedback("2FA error.");
            }
        }
    }

    private async void OnImportSettingsClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        await Shell.Current.GoToAsync("//NavSettings");
    }

    private void ShowFeedback(string message)
    {
        _feedbackCts?.Cancel();
        _feedbackCts?.Dispose();
        var cts = new CancellationTokenSource();
        _feedbackCts = cts;

        FeedbackLabel.Text = message;
        FeedbackPill.IsVisible = true;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(3000, cts.Token).ConfigureAwait(false);
                MainThread.BeginInvokeOnMainThread(() => FeedbackPill.IsVisible = false);
            }
            catch (OperationCanceledException)
            {
                // Replaced by newer toast.
            }
        }, cts.Token);
    }
}
