#if WINDOWS
using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;
using PasswordVault.Core.Models;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Services;

/// <summary>
/// Hosts an authenticated, current-user-only local Named Pipe server for Chrome/Edge Native Messaging
/// and manages per-user Registry registration for com.vaultiq.app.
/// </summary>
public sealed partial class WindowsBrowserBridgeService : IDisposable
{
    public const string NativeHostId = "com.vaultiq.app";
    public const string OfficialEdgeExtensionId = "hpiogcdfnkfmgfficfnnofgnjhkljmie";
    private const string PipeName = "VaultiqNativeBridge_v1";
    private const string EnabledPreferenceKey = "AllowBrowserExtensionBridge";
    private const string ExtensionIdPreferenceKey = "BrowserExtensionId";
    private const int MaxFrameBytes = 1024 * 1024;

    private readonly VaultSessionService _session;
    private readonly TotpService _totp;
    private readonly WindowsTrayService _tray;
    private readonly InactivityAutoLockService _autoLock;
    private readonly CancellationTokenSource _cts = new();
    private Task? _serverTask;

    public WindowsBrowserBridgeService(
        VaultSessionService session,
        TotpService totp,
        WindowsTrayService tray,
        InactivityAutoLockService autoLock)
    {
        _session = session;
        _totp = totp;
        _tray = tray;
        _autoLock = autoLock;
    }

    public bool IsBridgeEnabled
    {
        get => Preferences.Default.Get(EnabledPreferenceKey, false);
        set => Preferences.Default.Set(EnabledPreferenceKey, value);
    }

    public string SavedExtensionId
    {
        get => Preferences.Default.Get(ExtensionIdPreferenceKey, string.Empty);
        set => Preferences.Default.Set(ExtensionIdPreferenceKey, value.Trim());
    }

    public bool IsNativeHostRegistered()
    {
        try
        {
            string? chromeVal = Registry.GetValue(
                $@"HKEY_CURRENT_USER\Software\Google\Chrome\NativeMessagingHosts\{NativeHostId}",
                null,
                null) as string;
            string? edgeVal = Registry.GetValue(
                $@"HKEY_CURRENT_USER\Software\Microsoft\Edge\NativeMessagingHosts\{NativeHostId}",
                null,
                null) as string;

            return (!string.IsNullOrWhiteSpace(chromeVal) && File.Exists(chromeVal)) ||
                   (!string.IsNullOrWhiteSpace(edgeVal) && File.Exists(edgeVal));
        }
        catch
        {
            return false;
        }
    }

    public string RegisterNativeHost(string chromeOrEdgeExtensionId)
    {
        string manifestPath = WriteNativeHostManifestAndRegistry(chromeOrEdgeExtensionId);
        IsBridgeEnabled = true;
        EnsureStarted();
        return manifestPath;
    }

    private string WriteNativeHostManifestAndRegistry(string chromeOrEdgeExtensionId)
    {
        string normalizedId = string.IsNullOrWhiteSpace(chromeOrEdgeExtensionId)
            ? OfficialEdgeExtensionId
            : NormalizeExtensionId(chromeOrEdgeExtensionId);
        if (string.IsNullOrEmpty(normalizedId))
        {
            throw new ArgumentException("Ange ett giltigt Chrome/Edge Extension ID (32 tecken, t.ex. abcdef...).");
        }

        string? hostExe = FindNativeHostExecutable();
        if (string.IsNullOrEmpty(hostExe))
        {
            throw new FileNotFoundException("Kunde inte hitta Vaultiq.NativeHost.exe i programmappen.");
        }

        string appDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Vaultiq",
            "NativeMessaging");
        Directory.CreateDirectory(appDataDir);

        string deployedHostExe = Path.Combine(appDataDir, "Vaultiq.NativeHost.exe");
        if (!string.Equals(Path.GetFullPath(hostExe), Path.GetFullPath(deployedHostExe), StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                File.Copy(hostExe, deployedHostExe, overwrite: true);
            }
            catch (IOException)
            {
                // Keep existing deployed binary if currently in use by a browser process.
            }
        }

        var allowedOrigins = new List<string> { $"chrome-extension://{OfficialEdgeExtensionId}/" };
        string userOrigin = $"chrome-extension://{normalizedId}/";
        if (!allowedOrigins.Contains(userOrigin, StringComparer.OrdinalIgnoreCase))
        {
            allowedOrigins.Add(userOrigin);
        }

        string manifestPath = Path.Combine(appDataDir, $"{NativeHostId}.json");
        var manifest = new NativeHostManifest
        {
            Name = NativeHostId,
            Description = "Vaultiq Zero-Knowledge Local Browser Bridge",
            Path = File.Exists(deployedHostExe) ? deployedHostExe : hostExe,
            Type = "stdio",
            AllowedOrigins = [.. allowedOrigins]
        };

        string json = JsonSerializer.Serialize(manifest, BridgeJsonContext.Default.NativeHostManifest);
        File.WriteAllText(manifestPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        using (RegistryKey chromeKey = Registry.CurrentUser.CreateSubKey($@"Software\Google\Chrome\NativeMessagingHosts\{NativeHostId}"))
        {
            chromeKey.SetValue(null, manifestPath);
        }

        using (RegistryKey edgeKey = Registry.CurrentUser.CreateSubKey($@"Software\Microsoft\Edge\NativeMessagingHosts\{NativeHostId}"))
        {
            edgeKey.SetValue(null, manifestPath);
        }

        SavedExtensionId = normalizedId;
        return manifestPath;
    }

    public void EnsureStarted()
    {
        if (IsBridgeEnabled && !string.IsNullOrWhiteSpace(SavedExtensionId) && IsNativeHostRegistered())
        {
            try
            {
                _ = WriteNativeHostManifestAndRegistry(SavedExtensionId);
            }
            catch
            {
                // Best-effort refresh of manifest path.
            }
        }

        if (_serverTask is not null) return;
        _serverTask = Task.Run(() => RunPipeServerAsync(_cts.Token));
    }

    private async Task RunPipeServerAsync(CancellationToken token)
    {
        SecurityIdentifier? userSid = WindowsIdentity.GetCurrent().User;

        while (!token.IsCancellationRequested)
        {
            try
            {
                var pipeSecurity = new PipeSecurity();
                if (userSid is not null)
                {
                    pipeSecurity.AddAccessRule(new PipeAccessRule(
                        userSid,
                        PipeAccessRights.FullControl,
                        AccessControlType.Allow));
                }

                await using NamedPipeServerStream pipe = NamedPipeServerStreamAcl.Create(
                    PipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 4096,
                    outBufferSize: 65536,
                    pipeSecurity);

                await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
                byte[]? reqBytes = await ReadFrameAsync(pipe, token).ConfigureAwait(false);
                if (reqBytes is null)
                {
                    continue;
                }

                byte[] respBytes = HandleRequest(reqBytes);
                await WriteFrameAsync(pipe, respBytes, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                await Task.Delay(250, token).ConfigureAwait(false);
            }
        }
    }

    private byte[] HandleRequest(byte[] reqBytes)
    {
        try
        {
            BridgeRequest? req = JsonSerializer.Deserialize(reqBytes, BridgeJsonContext.Default.BridgeRequest);
            string action = (req?.Action ?? string.Empty).Trim().ToLowerInvariant();

            if (!IsBridgeEnabled && action != "ping")
            {
                return JsonSerializer.SerializeToUtf8Bytes(
                    new BridgeResponse { Ok = false, Disabled = true, Error = "Browser bridge is disabled in Vaultiq Settings." },
                    BridgeJsonContext.Default.BridgeResponse);
            }

            if (action == "ping")
            {
                return JsonSerializer.SerializeToUtf8Bytes(
                    new BridgeResponse
                    {
                        Ok = true,
                        App = "Vaultiq",
                        Version = "1.3.0",
                        Unlocked = _session.IsUnlocked,
                        Disabled = !IsBridgeEnabled
                    },
                    BridgeJsonContext.Default.BridgeResponse);
            }

            if (action == "unlock_prompt")
            {
                _tray.RestoreFromTray(triggerQuickSearch: false);
                return JsonSerializer.SerializeToUtf8Bytes(
                    new BridgeResponse { Ok = true, Unlocked = _session.IsUnlocked },
                    BridgeJsonContext.Default.BridgeResponse);
            }

            if (!_session.IsUnlocked)
            {
                return JsonSerializer.SerializeToUtf8Bytes(
                    new BridgeResponse { Ok = false, Locked = true, Unlocked = false, Error = "Vault is locked." },
                    BridgeJsonContext.Default.BridgeResponse);
            }

            if (action == "search")
            {
                _autoLock.RecordActivity();
                string domain = ExtractHost(req?.Domain);
                string query = (req?.Query ?? string.Empty).Trim();

                IReadOnlyList<VaultEntry> all = _session.GetActiveEntries();
                List<BridgeEntryDto> matches = RankAndFilterEntries(all, domain, query)
                    .Take(15)
                    .Select(ToDto)
                    .ToList();

                return JsonSerializer.SerializeToUtf8Bytes(
                    new BridgeResponse { Ok = true, Unlocked = true, Items = matches },
                    BridgeJsonContext.Default.BridgeResponse);
            }

            return JsonSerializer.SerializeToUtf8Bytes(
                new BridgeResponse { Ok = false, Error = "Unknown action." },
                BridgeJsonContext.Default.BridgeResponse);
        }
        catch (Exception ex)
        {
            return JsonSerializer.SerializeToUtf8Bytes(
                new BridgeResponse { Ok = false, Error = ex.Message },
                BridgeJsonContext.Default.BridgeResponse);
        }
    }

    private IEnumerable<VaultEntry> RankAndFilterEntries(IReadOnlyList<VaultEntry> entries, string domain, string query)
    {
        if (!string.IsNullOrEmpty(query))
        {
            return entries
                .Where(e =>
                    e.Title.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    e.Username.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    e.Url.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    e.Category.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    e.CardHolderName.Contains(query, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(e => ScoreDomain(e, domain))
                .ThenByDescending(e => e.IsFavorite)
                .ThenBy(e => e.Title, StringComparer.OrdinalIgnoreCase);
        }

        if (!string.IsNullOrEmpty(domain))
        {
            var domainMatches = entries
                .Where(e => ScoreDomain(e, domain) > 0)
                .OrderByDescending(e => ScoreDomain(e, domain))
                .ThenByDescending(e => e.IsFavorite)
                .ToList();

            if (domainMatches.Count > 0)
            {
                return domainMatches;
            }
        }

        return entries
            .Where(e => e.EntryType is VaultEntryType.Login or VaultEntryType.Card)
            .OrderByDescending(e => e.IsFavorite)
            .ThenByDescending(e => e.UpdatedAtUtc);
    }

    private static int ScoreDomain(VaultEntry entry, string domain)
    {
        if (string.IsNullOrEmpty(domain) || entry.EntryType != VaultEntryType.Login)
        {
            return 0;
        }

        string entryHost = ExtractHost(entry.Url);
        if (!string.IsNullOrEmpty(entryHost))
        {
            if (string.Equals(entryHost, domain, StringComparison.OrdinalIgnoreCase)) return 100;
            if (domain.EndsWith("." + entryHost, StringComparison.OrdinalIgnoreCase) ||
                entryHost.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase)) return 80;
        }

        string baseLabel = domain.Split('.')[0];
        if (baseLabel.Length >= 3 && entry.Title.Contains(baseLabel, StringComparison.OrdinalIgnoreCase))
        {
            return 40;
        }

        return 0;
    }

    private static string ExtractHost(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string trimmed = raw.Trim();
        if (!trimmed.Contains("://", StringComparison.Ordinal))
        {
            trimmed = "https://" + trimmed;
        }
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri))
        {
            return raw.Trim().ToLowerInvariant();
        }

        string host = uri.Host.ToLowerInvariant();
        return host.StartsWith("www.", StringComparison.Ordinal) ? host[4..] : host;
    }

    private BridgeEntryDto ToDto(VaultEntry e)
    {
        string totpCode = string.Empty;
        if (e.EntryType == VaultEntryType.Login && e.HasTotp)
        {
            try
            {
                totpCode = _totp.GenerateCode(e.TotpSecret, DateTimeOffset.UtcNow, e.TotpDigits, e.TotpPeriodSeconds, e.TotpAlgorithm).Code;
            }
            catch
            {
                // Ignore invalid stored secret.
            }
        }

        return new BridgeEntryDto
        {
            Id = e.Id,
            EntryType = e.EntryType.ToString(),
            Title = e.Title,
            Username = e.Username,
            Password = e.Password,
            Url = e.Url,
            TotpCode = totpCode,
            CardHolderName = e.CardHolderName,
            CardNumber = e.CardNumber,
            CardNumberMasked = e.MaskedCardNumber,
            CardExpiry = e.CardExpiry,
            CardCvv = e.CardCvv,
            IsFavorite = e.IsFavorite
        };
    }

    private static string NormalizeExtensionId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string s = raw.Trim();
        if (s.StartsWith("chrome-extension://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["chrome-extension://".Length..];
        }
        else if (s.StartsWith("extension://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["extension://".Length..];
        }
        s = s.Trim('/').ToLowerInvariant();
        return s.Length == 32 && s.All(c => c is >= 'a' and <= 'p') ? s : string.Empty;
    }

    private static string? FindNativeHostExecutable()
    {
        string candidate1 = Path.Combine(AppContext.BaseDirectory, "Vaultiq.NativeHost.exe");
        if (File.Exists(candidate1)) return candidate1;

        string candidate2 = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory,
            "..", "..", "..", "..", "Vaultiq.NativeHost", "bin", "Release", "net11.0-windows10.0.19041.0", "Vaultiq.NativeHost.exe"));
        if (File.Exists(candidate2)) return candidate2;

        return null;
    }

    private static async Task<byte[]?> ReadFrameAsync(Stream stream, CancellationToken token)
    {
        byte[] lenBuf = new byte[4];
        int readLen = await ReadExactAsync(stream, lenBuf, 0, 4, token).ConfigureAwait(false);
        if (readLen < 4) return null;

        int payloadLen = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
        if (payloadLen <= 0 || payloadLen > MaxFrameBytes) return null;

        byte[] payload = new byte[payloadLen];
        int got = await ReadExactAsync(stream, payload, 0, payloadLen, token).ConfigureAwait(false);
        return got == payloadLen ? payload : null;
    }

    private static async Task WriteFrameAsync(Stream stream, byte[] payload, CancellationToken token)
    {
        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lenBuf, payload.Length);
        await stream.WriteAsync(lenBuf, token).ConfigureAwait(false);
        await stream.WriteAsync(payload, token).ConfigureAwait(false);
        await stream.FlushAsync(token).ConfigureAwait(false);
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken token)
    {
        int total = 0;
        while (total < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset + total, count - total), token).ConfigureAwait(false);
            if (n == 0) return total;
            total += n;
        }
        return total;
    }

    public void Dispose()
    {
        _cts.Cancel();
        _cts.Dispose();
    }

    internal sealed class NativeHostManifest
    {
        [JsonPropertyName("name")]
        public string Name { get; set; } = string.Empty;

        [JsonPropertyName("description")]
        public string Description { get; set; } = string.Empty;

        [JsonPropertyName("path")]
        public string Path { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = "stdio";

        [JsonPropertyName("allowed_origins")]
        public List<string> AllowedOrigins { get; set; } = [];
    }

    internal sealed class BridgeRequest
    {
        [JsonPropertyName("action")]
        public string? Action { get; set; }

        [JsonPropertyName("domain")]
        public string? Domain { get; set; }

        [JsonPropertyName("query")]
        public string? Query { get; set; }
    }

    internal sealed class BridgeResponse
    {
        [JsonPropertyName("ok")]
        public bool Ok { get; set; }

        [JsonPropertyName("app")]
        public string? App { get; set; }

        [JsonPropertyName("version")]
        public string? Version { get; set; }

        [JsonPropertyName("unlocked")]
        public bool Unlocked { get; set; }

        [JsonPropertyName("locked")]
        public bool Locked { get; set; }

        [JsonPropertyName("disabled")]
        public bool Disabled { get; set; }

        [JsonPropertyName("error")]
        public string? Error { get; set; }

        [JsonPropertyName("items")]
        public List<BridgeEntryDto>? Items { get; set; }
    }

    internal sealed class BridgeEntryDto
    {
        [JsonPropertyName("id")]
        public Guid Id { get; set; }

        [JsonPropertyName("entryType")]
        public string EntryType { get; set; } = "Login";

        [JsonPropertyName("title")]
        public string Title { get; set; } = string.Empty;

        [JsonPropertyName("username")]
        public string Username { get; set; } = string.Empty;

        [JsonPropertyName("password")]
        public string Password { get; set; } = string.Empty;

        [JsonPropertyName("url")]
        public string Url { get; set; } = string.Empty;

        [JsonPropertyName("totpCode")]
        public string TotpCode { get; set; } = string.Empty;

        [JsonPropertyName("cardHolderName")]
        public string CardHolderName { get; set; } = string.Empty;

        [JsonPropertyName("cardNumber")]
        public string CardNumber { get; set; } = string.Empty;

        [JsonPropertyName("cardNumberMasked")]
        public string CardNumberMasked { get; set; } = string.Empty;

        [JsonPropertyName("cardExpiry")]
        public string CardExpiry { get; set; } = string.Empty;

        [JsonPropertyName("cardCvv")]
        public string CardCvv { get; set; } = string.Empty;

        [JsonPropertyName("isFavorite")]
        public bool IsFavorite { get; set; }
    }

    [JsonSourceGenerationOptions(WriteIndented = true)]
    [JsonSerializable(typeof(NativeHostManifest))]
    [JsonSerializable(typeof(BridgeRequest))]
    [JsonSerializable(typeof(BridgeResponse))]
    [JsonSerializable(typeof(BridgeEntryDto))]
    internal partial class BridgeJsonContext : JsonSerializerContext
    {
    }
}
#endif
