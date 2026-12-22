using System.Text.Json.Serialization;
using PasswordVault.Core.Models;
using PasswordVault.Core.Sync;

namespace PasswordVault.Core.Serialization;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = false)]
[JsonSerializable(typeof(VaultDocument))]
[JsonSerializable(typeof(VaultEntry))]
[JsonSerializable(typeof(VaultEntryType))]
[JsonSerializable(typeof(PasswordHistoryItem))]
[JsonSerializable(typeof(SyncHello))]
[JsonSerializable(typeof(SyncRequest))]
[JsonSerializable(typeof(SyncResponse))]
[JsonSerializable(typeof(WifiSyncService.DiscoveryAnnouncement))]
internal partial class VaultJsonContext : JsonSerializerContext
{
}
