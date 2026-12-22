using PasswordVault.Core.Models;

namespace PasswordVault.Core.Security;

public sealed record PasswordAuditReport(
    int TotalActiveEntries,
    IReadOnlyList<VaultEntry> WeakEntries,
    IReadOnlyList<IReadOnlyList<VaultEntry>> ReusedGroups,
    IReadOnlyList<VaultEntry> MissingTotpEntries);

/// <summary>
/// In-memory audit for weak, reused, and non-2FA login entries (no network I/O).
/// </summary>
public sealed class PasswordAuditService
{
    private readonly PasswordGeneratorService _generator = new();

    public PasswordAuditReport Analyze(VaultDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);

        List<VaultEntry> active = document.Entries
            .Where(e => !e.IsDeleted && e.EntryType == VaultEntryType.Login)
            .Select(e => e.Clone())
            .ToList();

        var weak = new List<VaultEntry>();
        foreach (VaultEntry entry in active)
        {
            if (string.IsNullOrEmpty(entry.Password))
            {
                continue;
            }

            PasswordStrengthResult strength = _generator.EstimateStrength(entry.Password);
            if (strength.Score < 50)
            {
                weak.Add(entry);
            }
        }

        var reusedGroups = active
            .Where(e => !string.IsNullOrEmpty(e.Password))
            .GroupBy(e => e.Password, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => (IReadOnlyList<VaultEntry>)g.ToList())
            .ToList();

        var missingTotp = active
            .Where(e => !e.HasTotp)
            .ToList();

        return new PasswordAuditReport(active.Count, weak, reusedGroups, missingTotp);
    }
}
