using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PasswordVault.Core.Crypto;
using PasswordVault.Core.Models;
using PasswordVault.Core.Serialization;

namespace PasswordVault.Core.Sync;

public enum SyncRequestMode
{
    TwoWayMerge = 1,
    ProvisionInitialVault = 2
}

public sealed record SyncHello(
    int ProtocolVersion,
    string DeviceName,
    Guid? VaultId,
    bool HasVault,
    byte[] SessionSalt);

public sealed record SyncRequest(
    SyncRequestMode Mode,
    string ClientDeviceName,
    VaultDocument? ClientDocument);

public sealed record SyncResponse(
    bool Success,
    string Message,
    VaultDocument? MergedDocument,
    byte[]? ProvisionedVaultBytes,
    int AddedFromRemote,
    int UpdatedFromRemote,
    int DeletedFromRemote);

public sealed record DiscoveredSyncHost(
    string DeviceName,
    string IpAddress,
    int TcpPort,
    bool HasVault,
    Guid? VaultId);

public sealed record SyncHostInfo(
    int TcpPort,
    string Pin,
    IReadOnlyList<string> LocalIpAddresses);

/// <summary>
/// Implements local Wi-Fi peer-to-peer vault synchronization and initial vault provisioning
/// over an AES-256-GCM encrypted TCP channel authenticated by a one-time 6-digit pairing PIN.
/// </summary>
public sealed class WifiSyncService
{
    public const int DefaultDiscoveryPort = 45872;
    public const int ProtocolVersion = 1;
    private const int MaxFrameBytes = 32 * 1024 * 1024; // 32 MiB safety limit
    private const int MaxFailedPinAttempts = 3;
    private static readonly byte[] HkdfInfo = "PasswordVault-WifiSync-v1"u8.ToArray();
    private static readonly byte[] DiscoveryMagic = "PVALV_DISCOVER_V1"u8.ToArray();

    private readonly VaultMergeService _mergeService = new();

    public static string GeneratePairingPin()
    {
        int pin = RandomNumberGenerator.GetInt32(0, 1_000_000);
        return pin.ToString("D6");
    }

    public static IReadOnlyList<string> GetLocalIPv4Addresses()
    {
        var addresses = new List<string>();
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation ip in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ip.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !IPAddress.IsLoopback(ip.Address))
                    {
                        addresses.Add(ip.Address.ToString());
                    }
                }
            }
        }
        catch
        {
            // Fall back to DNS host lookup below if interface enumeration is restricted.
        }

        if (addresses.Count == 0)
        {
            try
            {
                foreach (IPAddress addr in Dns.GetHostAddresses(Dns.GetHostName()))
                {
                    if (addr.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(addr))
                    {
                        addresses.Add(addr.ToString());
                    }
                }
            }
            catch
            {
                // Ignore DNS failures on offline interfaces.
            }
        }

        return addresses.Distinct().ToList();
    }

    public static IReadOnlyList<IPAddress> GetBroadcastAddresses()
    {
        var targets = new List<IPAddress>();
        try
        {
            foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (UnicastIPAddressInformation ip in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ip.Address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip.Address))
                    {
                        continue;
                    }

                    byte[] ipBytes = ip.Address.GetAddressBytes();
                    byte[] maskBytes = ip.IPv4Mask.GetAddressBytes();
                    if (ipBytes.Length == 4 && maskBytes.Length == 4 && maskBytes.Any(b => b != 0))
                    {
                        byte[] bcast = new byte[4];
                        for (int i = 0; i < 4; i++)
                        {
                            bcast[i] = (byte)(ipBytes[i] | ~maskBytes[i]);
                        }
                        targets.Add(new IPAddress(bcast));
                    }
                }
            }
        }
        catch
        {
            // Fall back to global broadcast below if interface enumeration fails.
        }

        targets.Add(IPAddress.Broadcast);
        return targets.Distinct().ToList();
    }

    /// <summary>
    /// Starts a local Wi-Fi sync host (TCP listener + UDP discovery responder) until cancelled.
    /// </summary>
    public async Task<SyncHostSession> StartHostAsync(
        string deviceName,
        Func<Task<VaultHostState>> getHostStateAsync,
        Func<VaultDocument, VaultMergeResult, Task> applyMergedDocumentAsync,
        Action<string>? onLog = null,
        int tcpPort = 0,
        int discoveryPort = DefaultDiscoveryPort,
        string? fixedPin = null,
        CancellationToken cancellationToken = default)
    {
        var listener = new TcpListener(IPAddress.Any, tcpPort);
        listener.Start();
        int boundTcpPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        string pin = fixedPin ?? GeneratePairingPin();

        var session = new SyncHostSession(
            listener,
            boundTcpPort,
            pin,
            deviceName,
            getHostStateAsync,
            applyMergedDocumentAsync,
            _mergeService,
            onLog,
            discoveryPort,
            cancellationToken);

        session.Start();
        await Task.CompletedTask;
        return session;
    }

    /// <summary>
    /// Broadcasts UDP discovery probes across every active IPv4 subnet and global broadcast to find active sync hosts.
    /// </summary>
    public async Task<IReadOnlyList<DiscoveredSyncHost>> DiscoverHostsAsync(
        TimeSpan? timeout = null,
        int discoveryPort = DefaultDiscoveryPort,
        CancellationToken cancellationToken = default)
    {
        var waitTime = timeout ?? TimeSpan.FromSeconds(2.5);
        var discovered = new Dictionary<string, DiscoveredSyncHost>(StringComparer.OrdinalIgnoreCase);

        using var udp = new UdpClient();
        udp.EnableBroadcast = true;
        udp.Client.Bind(new IPEndPoint(IPAddress.Any, 0));

        IReadOnlyList<IPAddress> broadcastTargets = GetBroadcastAddresses();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(waitTime);

        Task probeTask = Task.Run(async () =>
        {
            for (int attempt = 0; attempt < 4 && !timeoutCts.IsCancellationRequested; attempt++)
            {
                foreach (IPAddress addr in broadcastTargets)
                {
                    if (timeoutCts.IsCancellationRequested) break;
                    try
                    {
                        await udp.SendAsync(DiscoveryMagic, new IPEndPoint(addr, discoveryPort), timeoutCts.Token)
                            .ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore per-interface send errors (e.g. virtual adapters).
                    }
                }

                try
                {
                    await Task.Delay(450, timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }, timeoutCts.Token);

        try
        {
            while (!timeoutCts.IsCancellationRequested)
            {
                UdpReceiveResult result = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
                var announcement = JsonSerializer.Deserialize(result.Buffer, VaultJsonContext.Default.DiscoveryAnnouncement);
                if (announcement is null || announcement.TcpPort <= 0)
                {
                    continue;
                }

                string ip = result.RemoteEndPoint.Address.ToString();
                string key = $"{ip}:{announcement.TcpPort}";
                discovered[key] = new DiscoveredSyncHost(
                    announcement.DeviceName,
                    ip,
                    announcement.TcpPort,
                    announcement.HasVault,
                    announcement.VaultId);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal end of discovery window.
        }

        try
        {
            await probeTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Probe loop stopped at timeout.
        }

        return discovered.Values.ToList();
    }

    /// <summary>
    /// Connects to a sync host over TCP, derives an authenticated AES-256-GCM session key from the pairing PIN,
    /// and performs either a two-way merge or an initial encrypted vault download.
    /// </summary>
    public async Task<SyncResponse> ConnectAndSyncAsync(
        string hostIp,
        int tcpPort,
        string pin,
        string clientDeviceName,
        SyncRequestMode mode,
        VaultDocument? localDocument = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostIp);
        ArgumentException.ThrowIfNullOrWhiteSpace(pin);
        if (mode == SyncRequestMode.TwoWayMerge && localDocument is null)
        {
            throw new ArgumentNullException(nameof(localDocument), "Local document is required for two-way merge.");
        }

        using var client = new TcpClient();
        await client.ConnectAsync(hostIp.Trim(), tcpPort, cancellationToken).ConfigureAwait(false);
        await using NetworkStream stream = client.GetStream();

        byte[] helloBytes = await ReadPlainFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        var hello = JsonSerializer.Deserialize(helloBytes, VaultJsonContext.Default.SyncHello)
            ?? throw new InvalidDataException("Invalid sync hello payload.");

        if (hello.ProtocolVersion != ProtocolVersion)
        {
            throw new NotSupportedException($"Unsupported sync protocol version {hello.ProtocolVersion}.");
        }

        byte[] sessionKey = DeriveSessionKey(pin.Trim(), hello.SessionSalt);
        try
        {
            var request = new SyncRequest(mode, clientDeviceName, localDocument);
            byte[] reqJson = JsonSerializer.SerializeToUtf8Bytes(request, VaultJsonContext.Default.SyncRequest);
            await WriteEncryptedFrameAsync(stream, sessionKey, hello.SessionSalt, directionByte: 0x01, counter: 1, reqJson, cancellationToken)
                .ConfigureAwait(false);

            byte[] respBytes = await ReadEncryptedFrameAsync(stream, sessionKey, hello.SessionSalt, expectedDirectionByte: 0x02, cancellationToken)
                .ConfigureAwait(false);

            return JsonSerializer.Deserialize(respBytes, VaultJsonContext.Default.SyncResponse)
                ?? throw new InvalidDataException("Invalid sync response payload.");
        }
        catch (Exception ex) when (ex is CryptographicException or EndOfStreamException)
        {
            throw new UnauthorizedAccessException("Fel PIN-kod eller bruten krypterad anslutning.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    internal static byte[] DeriveSessionKey(string pin, byte[] sessionSalt)
    {
        byte[] pinBytes = Encoding.UTF8.GetBytes(pin);
        try
        {
            return HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                pinBytes,
                VaultCryptoService.KeySizeBytes,
                sessionSalt,
                HkdfInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pinBytes);
        }
    }

    internal static async Task WritePlainFrameAsync(
        Stream stream,
        byte[] payload,
        CancellationToken cancellationToken)
    {
        if (payload.Length > MaxFrameBytes)
        {
            throw new InvalidOperationException("Frame exceeds maximum allowed size.");
        }

        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lenBuf, payload.Length);
        await stream.WriteAsync(lenBuf, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<byte[]> ReadPlainFrameAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        byte[] lenBuf = new byte[4];
        await stream.ReadExactlyAsync(lenBuf, cancellationToken).ConfigureAwait(false);
        int len = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
        if (len <= 0 || len > MaxFrameBytes)
        {
            throw new InvalidDataException($"Invalid frame size: {len}.");
        }

        byte[] payload = new byte[len];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return payload;
    }

    internal static async Task WriteEncryptedFrameAsync(
        Stream stream,
        byte[] sessionKey,
        byte[] aad,
        byte directionByte,
        ulong counter,
        byte[] plaintext,
        CancellationToken cancellationToken)
    {
        byte[] nonce = new byte[VaultCryptoService.NonceSizeBytes];
        nonce[0] = directionByte;
        BinaryPrimitives.WriteUInt64LittleEndian(nonce.AsSpan(1, 8), counter);
        RandomNumberGenerator.Fill(nonce.AsSpan(9, 3));

        byte[] encrypted = VaultCryptoService.EncryptAesGcm(sessionKey, nonce, plaintext, aad);
        byte[] frame = new byte[nonce.Length + encrypted.Length];
        nonce.CopyTo(frame, 0);
        encrypted.CopyTo(frame, nonce.Length);

        await WritePlainFrameAsync(stream, frame, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<byte[]> ReadEncryptedFrameAsync(
        Stream stream,
        byte[] sessionKey,
        byte[] aad,
        byte expectedDirectionByte,
        CancellationToken cancellationToken)
    {
        byte[] frame = await ReadPlainFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        if (frame.Length < VaultCryptoService.NonceSizeBytes + VaultCryptoService.TagSizeBytes)
        {
            throw new InvalidDataException("Encrypted frame too short.");
        }

        ReadOnlySpan<byte> nonce = frame.AsSpan(0, VaultCryptoService.NonceSizeBytes);
        if (nonce[0] != expectedDirectionByte)
        {
            throw new CryptographicException("Unexpected frame direction byte.");
        }

        ReadOnlySpan<byte> ciphertextAndTag = frame.AsSpan(VaultCryptoService.NonceSizeBytes);
        return VaultCryptoService.DecryptAesGcm(sessionKey, nonce, ciphertextAndTag, aad);
    }

    internal sealed record DiscoveryAnnouncement(
        string DeviceName,
        int TcpPort,
        bool HasVault,
        Guid? VaultId);

    public sealed record VaultHostState(
        bool HasVault,
        Guid? VaultId,
        VaultDocument? UnlockedDocument,
        byte[]? EncryptedVaultFileBytes);

    public sealed class SyncHostSession : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly string _deviceName;
        private readonly Func<Task<VaultHostState>> _getHostStateAsync;
        private readonly Func<VaultDocument, VaultMergeResult, Task> _applyMergedDocumentAsync;
        private readonly VaultMergeService _mergeService;
        private readonly Action<string>? _onLog;
        private readonly int _discoveryPort;
        private readonly CancellationTokenSource _cts;
        private UdpClient? _udpResponder;
        private Task? _tcpLoopTask;
        private Task? _udpLoopTask;
        private int _failedPinAttempts;

        internal SyncHostSession(
            TcpListener listener,
            int tcpPort,
            string pin,
            string deviceName,
            Func<Task<VaultHostState>> getHostStateAsync,
            Func<VaultDocument, VaultMergeResult, Task> applyMergedDocumentAsync,
            VaultMergeService mergeService,
            Action<string>? onLog,
            int discoveryPort,
            CancellationToken externalToken)
        {
            _listener = listener;
            TcpPort = tcpPort;
            Pin = pin;
            _deviceName = deviceName;
            _getHostStateAsync = getHostStateAsync;
            _applyMergedDocumentAsync = applyMergedDocumentAsync;
            _mergeService = mergeService;
            _onLog = onLog;
            _discoveryPort = discoveryPort;
            _cts = CancellationTokenSource.CreateLinkedTokenSource(externalToken);
            Info = new SyncHostInfo(tcpPort, pin, GetLocalIPv4Addresses());
        }

        public int TcpPort { get; }
        public int BoundDiscoveryPort { get; private set; }
        public string Pin { get; private set; }
        public SyncHostInfo Info { get; }

        internal void Start()
        {
            try
            {
                _udpResponder = new UdpClient();
                _udpResponder.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                _udpResponder.Client.Bind(new IPEndPoint(IPAddress.Any, _discoveryPort));
                BoundDiscoveryPort = ((IPEndPoint)_udpResponder.Client.LocalEndPoint!).Port;
                _udpLoopTask = Task.Run(() => DiscoveryLoopAsync(_cts.Token), _cts.Token);
            }
            catch (Exception ex)
            {
                _onLog?.Invoke($"UDP-upptäckt kunde inte startas på port {_discoveryPort}: {ex.Message}");
            }

            _tcpLoopTask = Task.Run(() => AcceptLoopAsync(_cts.Token), _cts.Token);
        }

        private async Task DiscoveryLoopAsync(CancellationToken token)
        {
            if (_udpResponder is null) return;

            while (!token.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult packet = await _udpResponder.ReceiveAsync(token).ConfigureAwait(false);
                    if (!packet.Buffer.AsSpan().SequenceEqual(DiscoveryMagic))
                    {
                        continue;
                    }

                    VaultHostState state = await _getHostStateAsync().ConfigureAwait(false);
                    var announcement = new DiscoveryAnnouncement(_deviceName, TcpPort, state.HasVault, state.VaultId);
                    byte[] response = JsonSerializer.SerializeToUtf8Bytes(announcement, VaultJsonContext.Default.DiscoveryAnnouncement);
                    await _udpResponder.SendAsync(response, packet.RemoteEndPoint, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Keep discovery loop alive on transient network errors.
                }
            }
        }

        private async Task AcceptLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient? client = null;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(client, token), token);
                }
                catch (OperationCanceledException)
                {
                    client?.Dispose();
                    break;
                }
                catch (ObjectDisposedException)
                {
                    client?.Dispose();
                    break;
                }
                catch (Exception ex)
                {
                    client?.Dispose();
                    _onLog?.Invoke($"Nätverksfel i synkvärd: {ex.Message}");
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken token)
        {
            using (client)
            await using (NetworkStream stream = client.GetStream())
            {
                string remoteIp = ((IPEndPoint?)client.Client.RemoteEndPoint)?.Address.ToString() ?? "okänd";
                byte[] sessionSalt = RandomNumberGenerator.GetBytes(16);
                VaultHostState state = await _getHostStateAsync().ConfigureAwait(false);

                var hello = new SyncHello(ProtocolVersion, _deviceName, state.VaultId, state.HasVault, sessionSalt);
                byte[] helloBytes = JsonSerializer.SerializeToUtf8Bytes(hello, VaultJsonContext.Default.SyncHello);
                await WritePlainFrameAsync(stream, helloBytes, token).ConfigureAwait(false);

                byte[] sessionKey = DeriveSessionKey(Pin, sessionSalt);
                try
                {
                    byte[] reqBytes = await ReadEncryptedFrameAsync(stream, sessionKey, sessionSalt, expectedDirectionByte: 0x01, token)
                        .ConfigureAwait(false);

                    Interlocked.Exchange(ref _failedPinAttempts, 0);

                    var request = JsonSerializer.Deserialize(reqBytes, VaultJsonContext.Default.SyncRequest)
                        ?? throw new InvalidDataException("Ogiltig synkbegäran.");

                    SyncResponse response;
                    if (request.Mode == SyncRequestMode.ProvisionInitialVault)
                    {
                        if (!state.HasVault || state.EncryptedVaultFileBytes is null)
                        {
                            response = new SyncResponse(false, "Värden saknar ett valv att skicka.", null, null, 0, 0, 0);
                        }
                        else
                        {
                            response = new SyncResponse(
                                true,
                                "Krypterat valv skickat.",
                                null,
                                state.EncryptedVaultFileBytes,
                                0,
                                0,
                                0);
                            _onLog?.Invoke($"Skickade krypterat valv till {request.ClientDeviceName} ({remoteIp}).");
                        }
                    }
                    else
                    {
                        if (state.UnlockedDocument is null || request.ClientDocument is null)
                        {
                            response = new SyncResponse(false, "Båda enheterna måste ha ett upplåst valv för tvåvägssynk.", null, null, 0, 0, 0);
                        }
                        else
                        {
                            VaultMergeResult mergeResult = _mergeService.Merge(state.UnlockedDocument, request.ClientDocument);
                            await _applyMergedDocumentAsync(mergeResult.MergedDocument, mergeResult).ConfigureAwait(false);

                            response = new SyncResponse(
                                true,
                                $"Synk klar med {request.ClientDeviceName}.",
                                mergeResult.MergedDocument,
                                null,
                                mergeResult.AddedFromRemote,
                                mergeResult.UpdatedFromRemote,
                                mergeResult.DeletedFromRemote);

                            _onLog?.Invoke(
                                $"Synkade med {request.ClientDeviceName} ({remoteIp}): +{mergeResult.AddedFromRemote} nya, ~{mergeResult.UpdatedFromRemote} uppdaterade, -{mergeResult.DeletedFromRemote} borttagna.");
                        }
                    }

                    byte[] respBytes = JsonSerializer.SerializeToUtf8Bytes(response, VaultJsonContext.Default.SyncResponse);
                    await WriteEncryptedFrameAsync(stream, sessionKey, sessionSalt, directionByte: 0x02, counter: 1, respBytes, token)
                        .ConfigureAwait(false);
                }
                catch (CryptographicException)
                {
                    int attempts = Interlocked.Increment(ref _failedPinAttempts);
                    _onLog?.Invoke($"Fel PIN-kod från {remoteIp} (försök {attempts}/{MaxFailedPinAttempts}).");
                    if (attempts >= MaxFailedPinAttempts)
                    {
                        _onLog?.Invoke("Max antal felaktiga PIN-försök nått – synksessionen stängs.");
                        await _cts.CancelAsync().ConfigureAwait(false);
                    }
                }
                catch (Exception ex)
                {
                    _onLog?.Invoke($"Synkfel med {remoteIp}: {ex.Message}");
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(sessionKey);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            try { _listener.Stop(); } catch { }
            try { _udpResponder?.Dispose(); } catch { }

            if (_tcpLoopTask is not null)
            {
                try { await _tcpLoopTask.ConfigureAwait(false); } catch { }
            }

            if (_udpLoopTask is not null)
            {
                try { await _udpLoopTask.ConfigureAwait(false); } catch { }
            }

            _cts.Dispose();
        }
    }
}
