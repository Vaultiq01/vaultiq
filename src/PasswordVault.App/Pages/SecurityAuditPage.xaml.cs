using PasswordVault.App.Services;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Pages;

public sealed class AuditFindingRow
{
    public required Guid EntryId { get; init; }
    public required string Title { get; init; }
    public required string Reason { get; init; }
    public required Color ReasonColor { get; init; }
    public required string ActionLabel { get; init; }
}

public partial class SecurityAuditPage : ContentPage
{
    private readonly VaultSessionService _session;
    private readonly PasswordAuditService _audit;
    private readonly HibpBreachCheckService _breachCheck;
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;
    private IReadOnlyList<BreachedEntryFinding> _latestBreaches = [];

    public SecurityAuditPage(
        VaultSessionService session,
        PasswordAuditService audit,
        HibpBreachCheckService breachCheck,
        LocalizationService loc,
        InactivityAutoLockService autoLock)
    {
        InitializeComponent();
        _session = session;
        _audit = audit;
        _breachCheck = breachCheck;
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

        _autoLock.RecordActivity();
        ApplyLocalization();
        RunAudit();
    }

    private void ApplyLocalization()
    {
        Title = _loc.T("AuditTitle");
        AuditHintLabel.Text = _loc.T("AuditHint");
        ReusedCaptionLabel.Text = _loc.T("AuditReused");
        WeakCaptionLabel.Text = _loc.T("AuditWeak");
        No2FaCaptionLabel.Text = _loc.T("AuditNo2Fa");
        AuditCleanTitleLabel.Text = _loc.T("AuditCleanTitle");
        AuditCleanSubtitleLabel.Text = _loc.T("AuditCleanSubtitle");
        BreachTitleLabel.Text = _loc.T("BreachCardTitle");
        BreachHintLabel.Text = _loc.T("BreachCardHint");
        BreachCheckButton.Text = _loc.T("BreachCheckBtn");
    }

    private async void OnRunBreachCheckClicked(object? sender, EventArgs e)
    {
        _autoLock.RecordActivity();
        VaultDocument? doc = _session.GetDocumentSnapshot();
        if (doc is null) return;

        BreachCheckButton.IsEnabled = false;
        BreachCheckButton.Text = _loc.T("BreachChecking");
        BreachStatusLabel.IsVisible = false;

        try
        {
            BreachCheckReport report = await _breachCheck.CheckDocumentAsync(doc);
            _latestBreaches = report.BreachedEntries;

            if (report.BreachedEntries.Count == 0)
            {
                BreachStatusLabel.TextColor = (Color)Application.Current!.Resources["SuccessGlow"];
                BreachStatusLabel.Text = _loc.Format("BreachCleanMsg", report.CheckedLoginCount);
            }
            else
            {
                BreachStatusLabel.TextColor = (Color)Application.Current!.Resources["Danger"];
                BreachStatusLabel.Text = _loc.Format("BreachFoundMsg", report.BreachedEntries.Count);
            }

            BreachStatusLabel.IsVisible = true;
            RunAudit();
        }
        catch (Exception ex)
        {
            BreachStatusLabel.TextColor = (Color)Application.Current!.Resources["Danger"];
            BreachStatusLabel.Text = $"{_loc.T("Error")}: {ex.Message}";
            BreachStatusLabel.IsVisible = true;
        }
        finally
        {
            BreachCheckButton.Text = _loc.T("BreachCheckBtn");
            BreachCheckButton.IsEnabled = true;
        }
    }

    private void RunAudit()
    {
        VaultDocument? doc = _session.GetDocumentSnapshot();
        if (doc is null) return;

        PasswordAuditReport report = _audit.Analyze(doc);

        int reusedEntriesCount = report.ReusedGroups.Sum(g => g.Count);
        ReusedCountLabel.Text = reusedEntriesCount.ToString();
        WeakCountLabel.Text = report.WeakEntries.Count.ToString();
        No2FaCountLabel.Text = report.MissingTotpEntries.Count.ToString();

        var danger = (Color)Application.Current!.Resources["Danger"];
        var warning = (Color)Application.Current!.Resources["Warning"];
        string actionLabel = _loc.T("AuditFix");
        var rows = new List<AuditFindingRow>();

        foreach (BreachedEntryFinding breached in _latestBreaches)
        {
            rows.Add(new AuditFindingRow
            {
                EntryId = breached.Entry.Id,
                Title = breached.Entry.Title,
                Reason = _loc.Format("BreachFindingReason", breached.BreachCount),
                ReasonColor = danger,
                ActionLabel = actionLabel
            });
        }

        foreach (IReadOnlyList<VaultEntry> group in report.ReusedGroups)
        {
            foreach (VaultEntry entry in group)
            {
                rows.Add(new AuditFindingRow
                {
                    EntryId = entry.Id,
                    Title = entry.Title,
                    Reason = _loc.Format("AuditReusedReason", group.Count),
                    ReasonColor = danger,
                    ActionLabel = actionLabel
                });
            }
        }

        foreach (VaultEntry weak in report.WeakEntries)
        {
            rows.Add(new AuditFindingRow
            {
                EntryId = weak.Id,
                Title = weak.Title,
                Reason = _loc.T("AuditWeakReason"),
                ReasonColor = warning,
                ActionLabel = actionLabel
            });
        }

        FindingsCollection.ItemsSource = rows;
    }

    private async void OnFindingTapped(object? sender, TappedEventArgs e)
    {
        _autoLock.RecordActivity();
        if (e.Parameter is Guid id)
        {
            await Shell.Current.GoToAsync($"{nameof(EntryDetailPage)}?entryId={id}");
        }
    }
}
