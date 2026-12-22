using System.Runtime.InteropServices;

namespace PasswordVault.App.Services;

/// <summary>
/// Prevents screenshots, screen recording, and app-switcher previews when enabled.
/// Uses SetWindowDisplayAffinity on Windows and WindowManagerFlags.Secure on Android.
/// </summary>
public sealed class ScreenCaptureProtectionService
{
    private const string PreferenceKey = "PreventScreenCapture";

#if WINDOWS
    private const uint WdaNone = 0x00000000;
    private const uint WdaMonitor = 0x00000001;
    private const uint WdaExcludeFromCapture = 0x00000011;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);
#endif

    public bool IsEnabled
    {
        get => Preferences.Default.Get(PreferenceKey, true);
        set
        {
            Preferences.Default.Set(PreferenceKey, value);
            ApplyToAllOpenWindows();
        }
    }

    public void ApplyToAllOpenWindows()
    {
        bool enabled = IsEnabled;

#if WINDOWS
        var windows = Application.Current?.Windows;
        if (windows is not null)
        {
            foreach (Window win in windows)
            {
                if (win.Handler?.PlatformView is Microsoft.UI.Xaml.Window winuiWindow)
                {
                    IntPtr hwnd = WinRT.Interop.WindowNative.GetWindowHandle(winuiWindow);
                    ApplyToWindowsHandle(hwnd, enabled);
                }
            }
        }
#elif ANDROID
        ApplyToAndroidActivity(Platform.CurrentActivity, enabled);
#endif
    }

#if WINDOWS
    public void ApplyToWindowsHandle(IntPtr hwnd, bool? overrideEnabled = null)
    {
        if (hwnd == IntPtr.Zero) return;
        bool enabled = overrideEnabled ?? IsEnabled;
        try
        {
            if (enabled)
            {
                if (!SetWindowDisplayAffinity(hwnd, WdaExcludeFromCapture))
                {
                    _ = SetWindowDisplayAffinity(hwnd, WdaMonitor);
                }
            }
            else
            {
                _ = SetWindowDisplayAffinity(hwnd, WdaNone);
            }
        }
        catch
        {
            // Ignore on unsupported hosts.
        }
    }
#elif ANDROID
    public static void ApplyToAndroidActivity(global::Android.App.Activity? activity, bool? overrideEnabled = null)
    {
        var window = activity?.Window;
        if (window is null) return;

        bool enabled = overrideEnabled ?? Preferences.Default.Get(PreferenceKey, true);
        if (enabled)
        {
            window.AddFlags(global::Android.Views.WindowManagerFlags.Secure);
        }
        else
        {
            window.ClearFlags(global::Android.Views.WindowManagerFlags.Secure);
        }
    }
#endif
}
