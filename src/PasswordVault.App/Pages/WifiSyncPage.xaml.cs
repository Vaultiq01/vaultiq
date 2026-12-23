using System.Text;
using PasswordVault.App.Services;
using PasswordVault.Core.Sync;

namespace PasswordVault.App.Pages;

public partial class WifiSyncPage : ContentPage
{
    private readonly VaultSessionService _session;
    private readonly WifiSyncService _wifiSync;
    private readonly InactivityAutoLockService _autoLock;
    private readonly LocalizationService _loc;
    private readonly StringBuilder _logBuilder = new();
    private WifiSyncService.SyncHostSession? _hostSession;

    public WifiSyncPage(
        VaultSessionService session,
        WifiSyncService wifiSync,
        InactivityAutoLockService autoLock,
        LocalizationService loc)
    {
        InitializeComponent();
        _session = session;
        _wifiSync = wifiSync;
        _autoLock = autoLock;
        _loc = loc;
    }

    protected override async void OnAppearing()
    {
        base.OnAppearing();
        if (_session.VaultExists && !_session.IsUnlocked)
        {
            await Shell.Current.GoToAsync("//UnlockPage");
            return;
        }

        Shell.SetNavBarIsVisible(this, DeviceInfo.Idiom == DeviceIdiom.Phone || !_session.IsUnlocked);
        _autoLock.RecordActivity();
        ApplyLocalization();

        bool canMerge = _session.IsUnlocked;
        HostCard.IsVisible = canMerge;
        ConnectSyncButton.Text = canMerge
            ? _loc.T("SyncNowBtn")
            : _loc.T("FetchInitialBtn");
        DiscoverButton.Text = _loc.T("DiscoverBtn");
        if (_hostSession is null)
        {
            ToggleHostButton.Text = _loc.T("StartHostBtn");
        }
    }

    private void ApplyLocalization()
    {
        Title = _loc.T("WifiSyncTitle");
        DesktopHeaderLabel.Text = _loc.T("WifiDesktopHeader");
        HostHeaderLabel.Text = _loc.T("WifiHostHeader");
        ClientHeaderLabel.Text = _loc.T("WifiClientHeader");
        Guide1Label.Text = _loc.T("WifiGuide1");
        Guide2Label.Text = _loc.T("WifiGuide2");
        Guide3Label.Text = _loc.T("WifiGuide3");
        HostPinCaptionLabel.Text = _loc.T("HostPinCaption");
        ArchTitleLabel.Text = _loc.T("WifiArchTitle");
        Arch1Label.Text = _loc.T("WifiArch1");
        Arch2Label.Text = _loc.T("WifiArch2");
        Arch3Label.Text = _loc.T("WifiArch3");
        Arch4Label.Text = _loc.T("WifiArch4");
        Arch5Label.Text = _loc.T("WifiArch5");
        Arch6Label.Text = _loc.T("WifiArch6");
    }

    protected override async void OnDisappearing()
    {
        base.OnDisappearing();
        await StopHostAsync();
    }

    private async void OnToggleHostClicked(object? sender, EventArgs e)
    {
        if (_hostSession is not null)
        {
            await StopHostAsync();
            return;
        }

        try
        {
            string deviceName = DeviceInfo.Current.Name;
            if (string.IsNullOrWhiteSpace(deviceName))
            {
                deviceName = DeviceInfo.Current.Platform.ToString();
            }

            _logBuilder.Clear();
            _hostSession = await _wifiSync.StartHostAsync(
                deviceName: deviceName,
                getHostStateAsync: () => _session.GetSyncHostStateAsync(),
                applyMergedDocumentAsync: async (merged, _) =>
                {
                    await _session.ApplyMergedDocumentAsync(merged);
                },
                onLog: msg =>
                {
                    MainThread.BeginInvokeOnMainThread(() =>
                    {
                        _logBuilder.AppendLine($"[{DateTime.Now:HH:mm:ss}] {msg}");
                        HostLogLabel.Text = _logBuilder.ToString().TrimEnd();
                        HostLogLabel.IsVisible = true;
                    });
                });

            string rawPin = _hostSession.Pin;
            HostPinLabel.Text = rawPin.Length == 6 ? $"{rawPin[..3]} - {rawPin[3..]}" : rawPin;

            string ipList = _hostSession.Info.LocalIpAddresses.Count > 0
                ? string.Join(" / ", _hostSession.Info.LocalIpAddresses)
                : "okänd IP";
            HostAddressLabel.Text = $"LOCAL ENDPOINT: {ipList} : {_hostSession.TcpPort}";

            HostInfoPanel.IsVisible = true;
            ToggleHostButton.Text = _loc.T("StopHostListeningBtn");
            ToggleHostButton.BackgroundColor = (Color)Application.Current!.Resources["Danger"];
            ToggleHostButton.TextColor = Colors.White;
        }
        catch (Exception ex)
        {
            await DisplayAlertAsync("Kunde inte starta värd", ex.Message, "OK");
        }
    }

    private async Task StopHostAsync()
    {
        if (_hostSession is not null)
        {
            await _hostSession.DisposeAsync();
            _hostSession = null;
        }

        HostInfoPanel.IsVisible = false;
        ToggleHostButton.Text = _loc.T("StartHostBtn");
        ToggleHostButton.BackgroundColor = (Color)Application.Current!.Resources["Primary"];
        ToggleHostButton.TextColor = Colors.White;
    }

    private async void OnDiscoverClicked(object? sender, EventArgs e)
    {
        DiscoverButton.IsEnabled = false;
        ShowClientStatus("Söker på lokalt Wi-Fi (2 sek)...", isError: false);
        try
        {
            IReadOnlyList<DiscoveredSyncHost> hosts = await _wifiSync.DiscoverHostsAsync(TimeSpan.FromSeconds(2));
            DiscoveredCollection.ItemsSource = hosts;
            DiscoveredCollection.IsVisible = hosts.Count > 0;

            if (hosts.Count == 0)
            {
                ShowClientStatus("Hittade inga enheter automatiskt. Ange IP och Port manuellt nedan.", isError: false);
            }
            else
            {
                ShowClientStatus($"Hittade {hosts.Count} enhet(er). Tryck på en för att fylla i.", isError: false);
            }
        }
        catch (Exception ex)
        {
            ShowClientStatus($"Sökfel: {ex.Message}", isError: true);
        }
        finally
        {
            DiscoverButton.IsEnabled = true;
        }
    }

    private void OnDiscoveredHostTapped(object? sender, TappedEventArgs e)
    {
        if (e.Parameter is DiscoveredSyncHost host)
        {
            TargetIpEntry.Text = host.IpAddress;
            TargetPortEntry.Text = host.TcpPort.ToString();
            PinEntry.Focus();
        }
    }

    private async void OnConnectSyncClicked(object? sender, EventArgs e)
    {
        string ip = (TargetIpEntry.Text ?? string.Empty).Trim();
        string portStr = (TargetPortEntry.Text ?? string.Empty).Trim();
        string pin = (PinEntry.Text ?? string.Empty).Trim();

        if (string.IsNullOrEmpty(ip) || !int.TryParse(portStr, out int port) || port <= 0 || port > 65535)
        {
            ShowClientStatus("Ange giltig IP-adress och port.", isError: true);
            return;
        }

        if (pin.Length != 6)
        {
            ShowClientStatus("Ange den 6-siffriga PIN-koden från värdenheten.", isError: true);
            return;
        }

        SetClientBusy(true);
        try
        {
            string deviceName = string.IsNullOrWhiteSpace(DeviceInfo.Current.Name)
                ? DeviceInfo.Current.Platform.ToString()
                : DeviceInfo.Current.Name;

            if (_session.IsUnlocked)
            {
                var snapshot = _session.GetDocumentSnapshot()!;
                SyncResponse response = await _wifiSync.ConnectAndSyncAsync(
                    ip,
                    port,
                    pin,
                    deviceName,
                    SyncRequestMode.TwoWayMerge,
                    snapshot);

                if (!response.Success || response.MergedDocument is null)
                {
                    ShowClientStatus(response.Message, isError: true);
                    return;
                }

                await _session.ApplyMergedDocumentAsync(response.MergedDocument);
                ShowClientStatus(
                    $"Synk klar! +{response.AddedFromRemote} nya, ~{response.UpdatedFromRemote} uppdaterade, -{response.DeletedFromRemote} borttagna.",
                    isError: false);
            }
            else
            {
                if (_session.VaultExists)
                {
                    bool overwrite = await DisplayAlertAsync(
                        "Ersätt lokalt valv?",
                        "Det finns redan en lokal valvfil på enheten. Vill du hämta och ersätta den med valvet från värden? (Lås upp lokalt först om du vill göra tvåvägssynk istället.)",
                        "Hämta och ersätt",
                        "Avbryt");
                    if (!overwrite) return;
                }

                SyncResponse response = await _wifiSync.ConnectAndSyncAsync(
                    ip,
                    port,
                    pin,
                    deviceName,
                    SyncRequestMode.ProvisionInitialVault);

                if (!response.Success || response.ProvisionedVaultBytes is null)
                {
                    ShowClientStatus(response.Message, isError: true);
                    return;
                }

                await _session.ImportProvisionedVaultBytesAsync(response.ProvisionedVaultBytes);
                await DisplayAlertAsync(
                    "Valv hämtat!",
                    "Den krypterade databasfilen har sparats lokalt. Lås upp den med ditt huvudlösenord.",
                    "OK");
                await Shell.Current.GoToAsync("//UnlockPage");
            }
        }
        catch (Exception ex)
        {
            ShowClientStatus($"Synk misslyckades: {ex.Message}", isError: true);
        }
        finally
        {
            SetClientBusy(false);
        }
    }

    private void SetClientBusy(bool busy)
    {
        SyncBusyIndicator.IsVisible = busy;
        SyncBusyIndicator.IsRunning = busy;
        ConnectSyncButton.IsEnabled = !busy;
        DiscoverButton.IsEnabled = !busy;
    }

    private void ShowClientStatus(string message, bool isError)
    {
        ClientStatusLabel.TextColor = (Color)Application.Current!.Resources[isError ? "Danger" : "SuccessGlow"];
        ClientStatusLabel.Text = message;
        ClientStatusLabel.IsVisible = true;
    }
}
