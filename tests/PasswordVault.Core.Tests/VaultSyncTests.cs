using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;
using PasswordVault.Core.Sync;

namespace PasswordVault.Core.Tests;

public class VaultSyncTests
{
    private static readonly Argon2ParametersConfig FastTestKdf = new(MemoryKiB: 8192, Iterations: 1, Parallelism: 1);

    [Fact]
    public void Merge_TwoWayAdditionsUpdatesAndTombstones_WorksDeterministically()
    {
        var t0 = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
        var t1 = t0.AddMinutes(10);
        var t2 = t0.AddMinutes(20);

        var sharedUpdated = Guid.NewGuid();
        var sharedDeleted = Guid.NewGuid();
        var localOnly = Guid.NewGuid();
        var remoteOnly = Guid.NewGuid();

        var local = new VaultDocument
        {
            Entries =
            [
                new VaultEntry { Id = sharedUpdated, Title = "Old Title", Password = "old", CreatedAtUtc = t0, UpdatedAtUtc = t0 },
                new VaultEntry { Id = sharedDeleted, Title = "ToDelete", Password = "x", CreatedAtUtc = t0, UpdatedAtUtc = t0 },
                new VaultEntry { Id = localOnly, Title = "PC Only", Password = "pc", CreatedAtUtc = t0, UpdatedAtUtc = t1 }
            ]
        };

        var remote = new VaultDocument
        {
            VaultId = local.VaultId,
            Entries =
            [
                new VaultEntry { Id = sharedUpdated, Title = "New Title", Password = "new", CreatedAtUtc = t0, UpdatedAtUtc = t2 },
                new VaultEntry { Id = sharedDeleted, Title = "ToDelete", Password = "x", CreatedAtUtc = t0, UpdatedAtUtc = t2, DeletedAtUtc = t2 },
                new VaultEntry { Id = remoteOnly, Title = "Android Only", Password = "mob", CreatedAtUtc = t0, UpdatedAtUtc = t1 }
            ]
        };

        var merger = new VaultMergeService();
        VaultMergeResult result = merger.Merge(local, remote);

        Assert.Equal(1, result.AddedFromRemote);
        Assert.Equal(1, result.UpdatedFromRemote);
        Assert.Equal(1, result.DeletedFromRemote);
        Assert.Equal(1, result.KeptLocal);

        Assert.Equal("New Title", result.MergedDocument.Entries.Single(e => e.Id == sharedUpdated).Title);
        Assert.True(result.MergedDocument.Entries.Single(e => e.Id == sharedDeleted).IsDeleted);
        Assert.Contains(result.MergedDocument.Entries, e => e.Id == localOnly);
        Assert.Contains(result.MergedDocument.Entries, e => e.Id == remoteOnly);
    }

    [Fact]
    public async Task WifiSync_TwoWayMergeOverLoopback_SyncsBothDevices()
    {
        var t0 = DateTimeOffset.UtcNow.AddMinutes(-5);
        var pcDoc = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Windows Entry", Password = "win", CreatedAtUtc = t0, UpdatedAtUtc = t0 }]
        };
        var phoneDoc = new VaultDocument
        {
            VaultId = pcDoc.VaultId,
            Entries = [new VaultEntry { Title = "Android Entry", Password = "and", CreatedAtUtc = t0, UpdatedAtUtc = t0 }]
        };

        var syncService = new WifiSyncService();
        await using var host = await syncService.StartHostAsync(
            deviceName: "TestPC",
            getHostStateAsync: () => Task.FromResult(new WifiSyncService.VaultHostState(true, pcDoc.VaultId, pcDoc, null)),
            applyMergedDocumentAsync: (merged, _) =>
            {
                pcDoc = merged;
                return Task.CompletedTask;
            },
            tcpPort: 0,
            discoveryPort: 0,
            fixedPin: "482913");

        SyncResponse response = await syncService.ConnectAndSyncAsync(
            "127.0.0.1",
            host.TcpPort,
            "482913",
            "TestAndroid",
            SyncRequestMode.TwoWayMerge,
            phoneDoc);

        Assert.True(response.Success);
        Assert.NotNull(response.MergedDocument);
        Assert.Equal(2, pcDoc.Entries.Count);
        Assert.Equal(2, response.MergedDocument!.Entries.Count);
        Assert.Contains(response.MergedDocument.Entries, e => e.Title == "Windows Entry");
        Assert.Contains(response.MergedDocument.Entries, e => e.Title == "Android Entry");
    }

    [Fact]
    public async Task WifiSync_InitialProvisioningOverLoopback_TransfersEncryptedVault()
    {
        var crypto = new VaultCryptoService();
        var initialDoc = new VaultDocument
        {
            Entries = [new VaultEntry { Title = "Seeded", Password = "abc" }]
        };
        (byte[] vaultBytes, var unlocked) = crypto.CreateNewVault("Master123!", initialDoc, FastTestKdf);
        using (unlocked) { }

        var syncService = new WifiSyncService();
        await using var host = await syncService.StartHostAsync(
            deviceName: "TestPC",
            getHostStateAsync: () => Task.FromResult(new WifiSyncService.VaultHostState(true, initialDoc.VaultId, initialDoc, vaultBytes)),
            applyMergedDocumentAsync: (_, _) => Task.CompletedTask,
            tcpPort: 0,
            discoveryPort: 0,
            fixedPin: "654321");

        SyncResponse response = await syncService.ConnectAndSyncAsync(
            "127.0.0.1",
            host.TcpPort,
            "654321",
            "NewAndroid",
            SyncRequestMode.ProvisionInitialVault);

        Assert.True(response.Success);
        Assert.NotNull(response.ProvisionedVaultBytes);

        using var openedOnAndroid = crypto.UnlockWithPassword(response.ProvisionedVaultBytes!, "Master123!");
        Assert.Equal("Seeded", Assert.Single(openedOnAndroid.Document.Entries).Title);
    }

    [Fact]
    public async Task WifiSync_WrongPin_ThrowsUnauthorizedAccessException()
    {
        var doc = new VaultDocument();
        var syncService = new WifiSyncService();
        await using var host = await syncService.StartHostAsync(
            deviceName: "TestPC",
            getHostStateAsync: () => Task.FromResult(new WifiSyncService.VaultHostState(true, doc.VaultId, doc, null)),
            applyMergedDocumentAsync: (_, _) => Task.CompletedTask,
            tcpPort: 0,
            discoveryPort: 0,
            fixedPin: "111222");

        await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
            syncService.ConnectAndSyncAsync(
                "127.0.0.1",
                host.TcpPort,
                "999999",
                "Attacker",
                SyncRequestMode.TwoWayMerge,
                doc));
    }

    [Fact]
    public void WifiSync_GetBroadcastAddresses_IncludesGlobalBroadcast()
    {
        var addrs = WifiSyncService.GetBroadcastAddresses();
        Assert.NotEmpty(addrs);
        Assert.Contains(System.Net.IPAddress.Broadcast, addrs);
    }

    [Fact]
    public async Task WifiSync_UdpDiscovery_FindsRunningHostOnSubnet()
    {
        var doc = new VaultDocument();
        var syncService = new WifiSyncService();
        await using var host = await syncService.StartHostAsync(
            deviceName: "DiscoveryTestHost",
            getHostStateAsync: () => Task.FromResult(new WifiSyncService.VaultHostState(true, doc.VaultId, doc, null)),
            applyMergedDocumentAsync: (_, _) => Task.CompletedTask,
            tcpPort: 0,
            discoveryPort: 0,
            fixedPin: "246810");

        Assert.True(host.BoundDiscoveryPort > 0);
        IReadOnlyList<DiscoveredSyncHost> found = await syncService.DiscoverHostsAsync(
            timeout: TimeSpan.FromMilliseconds(900),
            discoveryPort: host.BoundDiscoveryPort);

        Assert.Contains(found, h => h.DeviceName == "DiscoveryTestHost" && h.TcpPort == host.TcpPort);
    }
}
