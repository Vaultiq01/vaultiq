namespace PasswordVault.App.Services;

/// <summary>
/// Copies sensitive values to the system clipboard and automatically clears them after a short timeout.
/// </summary>
public static class ClipboardHelper
{
    private static CancellationTokenSource? _clearCts;

    public static async Task CopyWithAutoClearAsync(string value, bool isSensitive = true, int clearAfterSeconds = 30)
    {
        await Clipboard.Default.SetTextAsync(value);

        if (!isSensitive)
        {
            return;
        }

        _clearCts?.Cancel();
        _clearCts?.Dispose();
        var cts = new CancellationTokenSource();
        _clearCts = cts;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(clearAfterSeconds), cts.Token).ConfigureAwait(false);
                string? current = await MainThread.InvokeOnMainThreadAsync(() => Clipboard.Default.GetTextAsync()).ConfigureAwait(false);
                if (string.Equals(current, value, StringComparison.Ordinal))
                {
                    await MainThread.InvokeOnMainThreadAsync(() => Clipboard.Default.SetTextAsync(string.Empty)).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Replaced by a newer copy operation.
            }
            catch
            {
                // Best-effort background cleanup.
            }
        }, cts.Token);
    }
}
