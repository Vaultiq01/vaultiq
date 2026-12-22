using Android.Database;
using Android.Provider;
using AndroidX.Activity;
using AndroidX.Activity.Result;
using AndroidX.Activity.Result.Contract;
using PasswordVault.App.Services;

namespace PasswordVault.App.Platforms.Android;

/// <summary>
/// Saves Cold Key recovery files directly to USB-C OTG drives or external folders via
/// Android Storage Access Framework (ACTION_CREATE_DOCUMENT).
/// </summary>
public sealed class AndroidColdKeyStorageService : IColdKeyStorageService
{
    private static readonly object SyncLock = new();
    private static ActivityResultLauncher? _createDocumentLauncher;
    private static TaskCompletionSource<global::Android.Net.Uri?>? _pendingTcs;

    public static void RegisterActivity(ComponentActivity activity)
    {
        ArgumentNullException.ThrowIfNull(activity);
        _createDocumentLauncher = activity.RegisterForActivityResult(
            new ActivityResultContracts.CreateDocument("application/octet-stream"),
            new CreateDocumentCallback());
    }

    public async Task<string?> SaveColdKeyInteractiveAsync(string suggestedFileName, byte[] coldFileBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(suggestedFileName);
        ArgumentNullException.ThrowIfNull(coldFileBytes);

        ActivityResultLauncher? launcher = _createDocumentLauncher;
        if (launcher is null)
        {
            throw new InvalidOperationException("Android filsparning är inte redo än. Försök igen om ett ögonblick.");
        }

        TaskCompletionSource<global::Android.Net.Uri?> tcs;
        lock (SyncLock)
        {
            if (_pendingTcs is not null && !_pendingTcs.Task.IsCompleted)
            {
                _pendingTcs.TrySetCanceled();
            }

            tcs = new TaskCompletionSource<global::Android.Net.Uri?>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingTcs = tcs;
        }

        await MainThread.InvokeOnMainThreadAsync(() =>
        {
            launcher.Launch(suggestedFileName);
        }).ConfigureAwait(false);

        global::Android.Net.Uri? uri = await tcs.Task.ConfigureAwait(false);
        if (uri is null)
        {
            return null;
        }

        var context = Platform.CurrentActivity ?? global::Android.App.Application.Context;
        var resolver = context.ContentResolver
            ?? throw new InvalidOperationException("Android ContentResolver saknas.");

        await using (Stream output = resolver.OpenOutputStream(uri)
            ?? throw new InvalidOperationException("Kunde inte öppna vald fil för skrivning."))
        {
            await output.WriteAsync(coldFileBytes).ConfigureAwait(false);
            await output.FlushAsync().ConfigureAwait(false);
        }

        return TryGetDisplayName(resolver, uri) ?? suggestedFileName;
    }

    private static string? TryGetDisplayName(global::Android.Content.ContentResolver resolver, global::Android.Net.Uri uri)
    {
        try
        {
            using ICursor? cursor = resolver.Query(uri, [IOpenableColumns.DisplayName], null, null, null);
            if (cursor is not null && cursor.MoveToFirst())
            {
                int colIndex = cursor.GetColumnIndex(IOpenableColumns.DisplayName);
                if (colIndex >= 0)
                {
                    return cursor.GetString(colIndex);
                }
            }
        }
        catch
        {
            // Display name lookup is purely informational.
        }

        return uri.LastPathSegment;
    }

    private sealed class CreateDocumentCallback : Java.Lang.Object, IActivityResultCallback
    {
        public void OnActivityResult(Java.Lang.Object? result)
        {
            TaskCompletionSource<global::Android.Net.Uri?>? tcs;
            lock (SyncLock)
            {
                tcs = _pendingTcs;
                _pendingTcs = null;
            }

            tcs?.TrySetResult(result as global::Android.Net.Uri);
        }
    }
}
