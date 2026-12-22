using PasswordVault.Core.Models;

namespace PasswordVault.Core.Sync;

public sealed record VaultMergeResult(
    VaultDocument MergedDocument,
    int AddedFromRemote,
    int UpdatedFromRemote,
    int DeletedFromRemote,
    int KeptLocal);

/// <summary>
/// Performs deterministic entry-level two-way merging using UUIDs, UTC update timestamps, and soft-delete tombstones.
/// </summary>
public sealed class VaultMergeService
{
    public VaultMergeResult Merge(VaultDocument local, VaultDocument remote)
    {
        ArgumentNullException.ThrowIfNull(local);
        ArgumentNullException.ThrowIfNull(remote);

        var localMap = local.Entries.ToDictionary(e => e.Id, e => e.Clone());
        var remoteMap = remote.Entries.ToDictionary(e => e.Id, e => e.Clone());

        var mergedEntries = new List<VaultEntry>();
        int added = 0;
        int updated = 0;
        int deleted = 0;
        int keptLocal = 0;

        foreach (Guid id in localMap.Keys.Union(remoteMap.Keys))
        {
            bool inLocal = localMap.TryGetValue(id, out var l);
            bool inRemote = remoteMap.TryGetValue(id, out var r);

            if (inLocal && !inRemote)
            {
                mergedEntries.Add(l!);
                keptLocal++;
                continue;
            }

            if (!inLocal && inRemote)
            {
                mergedEntries.Add(r!);
                if (r!.IsDeleted) deleted++;
                else added++;
                continue;
            }

            // Present on both sides: newer UpdatedAtUtc wins.
            if (r!.UpdatedAtUtc > l!.UpdatedAtUtc)
            {
                mergedEntries.Add(r);
                if (r.IsDeleted && !l.IsDeleted) deleted++;
                else updated++;
            }
            else if (l.UpdatedAtUtc > r.UpdatedAtUtc)
            {
                mergedEntries.Add(l);
                keptLocal++;
            }
            else
            {
                // Exact timestamp tie: prefer tombstone if either is deleted, otherwise keep local.
                if (r.IsDeleted && !l.IsDeleted)
                {
                    mergedEntries.Add(r);
                    deleted++;
                }
                else
                {
                    mergedEntries.Add(l);
                    keptLocal++;
                }
            }
        }

        mergedEntries = mergedEntries
            .OrderByDescending(e => e.UpdatedAtUtc)
            .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();

        bool useRemoteAppTotp = (remote.AppTotpUpdatedAtUtc ?? DateTimeOffset.MinValue) >
                                (local.AppTotpUpdatedAtUtc ?? DateTimeOffset.MinValue);

        var mergedDoc = new VaultDocument
        {
            VaultId = local.VaultId != Guid.Empty ? local.VaultId : remote.VaultId,
            SchemaVersion = Math.Max(local.SchemaVersion, remote.SchemaVersion),
            Entries = mergedEntries,
            AppTotpEnabled = useRemoteAppTotp ? remote.AppTotpEnabled : local.AppTotpEnabled,
            AppTotpSecret = useRemoteAppTotp ? remote.AppTotpSecret : local.AppTotpSecret,
            AppTotpRecoveryCodeHashes = useRemoteAppTotp
                ? [.. remote.AppTotpRecoveryCodeHashes]
                : [.. local.AppTotpRecoveryCodeHashes],
            AppTotpUpdatedAtUtc = useRemoteAppTotp ? remote.AppTotpUpdatedAtUtc : local.AppTotpUpdatedAtUtc
        };

        return new VaultMergeResult(mergedDoc, added, updated, deleted, keptLocal);
    }
}
