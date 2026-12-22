namespace PasswordVault.App.Services;

/// <summary>
/// Automatically locks the vault after a configurable period of user inactivity or when backgrounded.
/// </summary>
public sealed class InactivityAutoLockService : IDisposable
{
    private const string TimeoutMinutesKey = "AutoLockMinutes";
    private const string LockOnBackgroundKey = "LockOnBackground";

    private readonly VaultSessionService _session;
    private readonly CancellationTokenSource _cts = new();
    private DateTimeOffset _lastActivityUtc = DateTimeOffset.UtcNow;
    private bool _started;

    public InactivityAutoLockService(VaultSessionService session)
    {
        _session = session;
        _session.VaultStateChanged += OnVaultStateChanged;
    }

    public int AutoLockMinutes
    {
        get => Preferences.Default.Get(TimeoutMinutesKey, 5);
        set
        {
            Preferences.Default.Set(TimeoutMinutesKey, Math.Max(0, value));
            RecordActivity();
        }
    }

    public bool LockOnBackground
    {
        get => Preferences.Default.Get(LockOnBackgroundKey, false);
        set => Preferences.Default.Set(LockOnBackgroundKey, value);
    }

    public void Start()
    {
        if (_started) return;
        _started = true;
        _ = RunMonitorLoopAsync(_cts.Token);
    }

    public void RecordActivity()
    {
        _lastActivityUtc = DateTimeOffset.UtcNow;
    }

    public void OnAppBackgrounded()
    {
        if (LockOnBackground && _session.IsUnlocked)
        {
            LockAndNavigateToUnlock();
        }
    }

    private void OnVaultStateChanged()
    {
        if (_session.IsUnlocked)
        {
            RecordActivity();
        }
    }

    private async Task RunMonitorLoopAsync(CancellationToken token)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(5));
        try
        {
            while (await timer.WaitForNextTickAsync(token).ConfigureAwait(false))
            {
                int minutes = AutoLockMinutes;
                if (minutes <= 0 || !_session.IsUnlocked)
                {
                    continue;
                }

                if (DateTimeOffset.UtcNow - _lastActivityUtc >= TimeSpan.FromMinutes(minutes))
                {
                    LockAndNavigateToUnlock();
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }

    private void LockAndNavigateToUnlock()
    {
        _session.Lock();
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            try
            {
                if (Shell.Current is not null)
                {
                    await Shell.Current.GoToAsync("//UnlockPage");
                }
            }
            catch
            {
                // Ignore navigation errors if window is closing.
            }
        });
    }

    public void Dispose()
    {
        _session.VaultStateChanged -= OnVaultStateChanged;
        _cts.Cancel();
        _cts.Dispose();
    }
}
