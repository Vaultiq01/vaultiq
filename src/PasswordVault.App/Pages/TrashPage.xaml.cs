using PasswordVault.App.Services;
using PasswordVault.Core.Models;

namespace PasswordVault.App.Pages;

public sealed class TrashEntryRow
{
    public required Guid Id { get; init; }
    public required string Title { get; init; }
    public required string Username { get; init; }
    public required string DeletedDisplay { get; init; }
    public required string RestoreText { get; init; }
    public required string PurgeText { get; init; }
}

public partial class TrashPage : ContentPage
{
    private readonly VaultSessionService _session;
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;

    public TrashPage(
        VaultSessionService session,
        LocalizationService loc,
        InactivityAutoLockService autoLock)
    {
        InitializeComponent();
        _session = session;
        _loc = loc;
        _autoLock = autoLock;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (!_session.IsUnlocked)
        {
            await Shell.Current.GoToAsync("//UnlockPage");
            return;
        }

        Shell.SetNavBarIsVisible(this, DeviceInfo.Idiom == DeviceIdiom.Phone || Navigation.NavigationStack.Count > 1);
        _autoLock.RecordActivity();
        ApplyLocalization();
        RefreshList();
    }

    private void ApplyLocalization()
    {
        Title = _loc.T("TrashTitle");
        DesktopHeaderLabel.Text = _loc.T("TrashTitle");
        TrashHintLabel.Text = _loc.T("TrashHint");
        TrashEmptyTitleLabel.Text = _loc.T("TrashEmptyTitle");
        TrashEmptySubLabel.Text = _loc.T("TrashEmptySubtitle");
        EmptyTrashButton.Text = _loc.T("EmptyTrashBtn");
    }

    private void RefreshList()
    {
        IReadOnlyList<VaultEntry> deleted = _session.GetDeletedEntries();
        string prefix = _loc.T("DeletedAtPrefix");
        string restoreText = _loc.T("RestoreBtn");
        string purgeText = _loc.T("Delete");

        var rows = deleted.Select(e => new TrashEntryRow
        {
            Id = e.Id,
            Title = string.IsNullOrWhiteSpace(e.Title) ? "(Untitled)" : e.Title,
            Username = e.EntryType switch
            {
                VaultEntryType.Card => e.MaskedCardNumber,
                VaultEntryType.SecureNote => _loc.T("SecureNoteBadge"),
                _ => e.Username
            },
            DeletedDisplay = prefix + (e.DeletedAtUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? string.Empty),
            RestoreText = restoreText,
            PurgeText = purgeText
        }).ToList();

        TrashCollection.ItemsSource = rows;
        EmptyTrashButton.IsVisible = rows.Count > 0;
    }

    private async void OnRestoreClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (sender is Button { CommandParameter: Guid id })
        {
            await _session.RestoreEntryAsync(id);
            RefreshList();
        }
    }

    private async void OnPurgeClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        if (sender is Button { CommandParameter: Guid id })
        {
            bool confirm = await DisplayAlertAsync(
                _loc.T("DeleteForeverBtn"),
                _loc.T("EmptyTrashConfirmMsg"),
                _loc.T("DeleteForeverBtn"),
                _loc.T("Cancel"));
            if (!confirm) return;

            await _session.PurgeEntryPermanentlyAsync(id);
            RefreshList();
        }
    }

    private async void OnEmptyTrashClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        bool confirm = await DisplayAlertAsync(
            _loc.T("EmptyTrashConfirmTitle"),
            _loc.T("EmptyTrashConfirmMsg"),
            _loc.T("EmptyTrashBtn"),
            _loc.T("Cancel"));
        if (!confirm) return;

        await _session.EmptyTrashAsync();
        RefreshList();
    }
}
