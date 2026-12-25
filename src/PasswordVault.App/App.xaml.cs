using System.Runtime.InteropServices;
using PasswordVault.App.Services;

namespace PasswordVault.App;

public partial class App : Application
{
    private readonly InactivityAutoLockService _autoLock;
    private readonly KeyboardShortcutService _shortcuts;
    private readonly ScreenCaptureProtectionService _screenProtection;
    private readonly ThemeService _theme;
    private readonly IServiceProvider _services;
#if WINDOWS
    private readonly WindowsTrayService _tray;
    private readonly WindowsBrowserBridgeService _browserBridge;
#endif

#if WINDOWS
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
#endif

    public App(
        InactivityAutoLockService autoLock,
        KeyboardShortcutService shortcuts,
#if WINDOWS
        WindowsTrayService tray,
        WindowsBrowserBridgeService browserBridge,
#endif
        ScreenCaptureProtectionService screenProtection,
        ThemeService theme,
        IServiceProvider services)
    {
        InitializeComponent();
        _theme = theme;
        _theme.Initialize(this);
        _autoLock = autoLock;
        _shortcuts = shortcuts;
#if WINDOWS
        _tray = tray;
        _browserBridge = browserBridge;
#endif
        _screenProtection = screenProtection;
        _services = services;
        _autoLock.Start();
    }

    protected override Window CreateWindow(IActivationState? activationState)
    {
        var shell = _services.GetRequiredService<AppShell>();
        var window = new Window(shell)
        {
            Title = "Vaultiq — Encrypted Local Vault"
        };

#if WINDOWS
        window.HandlerChanged += (_, _) =>
        {
            if (window.Handler?.PlatformView is Microsoft.UI.Xaml.Window winuiWindow)
            {
                var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(winuiWindow);
                var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
                var appWindow = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId);

                string iconPath = Path.Combine(AppContext.BaseDirectory, "vaultiq.ico");
                if (File.Exists(iconPath))
                {
                    appWindow.SetIcon(iconPath);
                }

                appWindow.Resize(new global::Windows.Graphics.SizeInt32(1080, 740));
                ApplyWindowsTitleBar(hwnd, appWindow, _theme.IsDarkEffective);
                _screenProtection.ApplyToWindowsHandle(hwnd);
                _tray.Initialize(hwnd, appWindow);
                _browserBridge.EnsureStarted();

                if (winuiWindow.Content is Microsoft.UI.Xaml.FrameworkElement rootFe)
                {
                    rootFe.RequestedTheme = _theme.IsDarkEffective
                        ? Microsoft.UI.Xaml.ElementTheme.Dark
                        : Microsoft.UI.Xaml.ElementTheme.Light;
                }

                _theme.ThemeChanged += () => MainThread.BeginInvokeOnMainThread(() =>
                {
                    ApplyWindowsTitleBar(hwnd, appWindow, _theme.IsDarkEffective);
                    if (winuiWindow.Content is Microsoft.UI.Xaml.FrameworkElement fe)
                    {
                        fe.RequestedTheme = _theme.IsDarkEffective
                            ? Microsoft.UI.Xaml.ElementTheme.Dark
                            : Microsoft.UI.Xaml.ElementTheme.Light;
                    }
                });

                if (winuiWindow.Content is Microsoft.UI.Xaml.UIElement rootElement)
                {
                    rootElement.PreviewKeyDown += (_, args) =>
                    {
                        _autoLock.RecordActivity();

                        var ctrlState = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(global::Windows.System.VirtualKey.Control);
                        bool ctrlDown = (ctrlState & global::Windows.UI.Core.CoreVirtualKeyStates.Down) == global::Windows.UI.Core.CoreVirtualKeyStates.Down;
                        if (!ctrlDown) return;

                        var shiftState = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(global::Windows.System.VirtualKey.Shift);
                        bool shiftDown = (shiftState & global::Windows.UI.Core.CoreVirtualKeyStates.Down) == global::Windows.UI.Core.CoreVirtualKeyStates.Down;

                        switch (args.Key)
                        {
                            case global::Windows.System.VirtualKey.F:
                                _shortcuts.Trigger(VaultShortcutAction.FocusSearch);
                                args.Handled = true;
                                break;
                            case global::Windows.System.VirtualKey.V when shiftDown:
                                _tray.TriggerQuickSearch();
                                args.Handled = true;
                                break;
                            case global::Windows.System.VirtualKey.N:
                                _shortcuts.Trigger(VaultShortcutAction.NewEntry);
                                args.Handled = true;
                                break;
                            case global::Windows.System.VirtualKey.L:
                                _shortcuts.Trigger(VaultShortcutAction.LockVault);
                                args.Handled = true;
                                break;
                        }
                    };
                }
            }
        };
#endif

        return window;
    }

#if WINDOWS
    private static void ApplyWindowsTitleBar(IntPtr hwnd, Microsoft.UI.Windowing.AppWindow appWindow, bool isDark)
    {
        try
        {
            int useDarkMode = isDark ? 1 : 0;
            _ = DwmSetWindowAttribute(hwnd, 20, ref useDarkMode, sizeof(int));

            // DWMWA_BORDER_COLOR = 34, DWMWA_CAPTION_COLOR = 35, DWMWA_TEXT_COLOR = 36 (COLORREF = 0x00BBGGRR)
            int captionColorRef = isDark ? 0x001A0F0B : 0x00FBF6F4; // #0B0F1A vs #F4F6FB
            int textColorRef = isDark ? 0x00FCFAF8 : 0x002A170F;    // #F8FAFC vs #0F172A
            int borderColorRef = isDark ? 0x004D2F23 : 0x00E8DCD6;  // #232F4D vs #D6DCE8
            _ = DwmSetWindowAttribute(hwnd, 35, ref captionColorRef, sizeof(int));
            _ = DwmSetWindowAttribute(hwnd, 36, ref textColorRef, sizeof(int));
            _ = DwmSetWindowAttribute(hwnd, 34, ref borderColorRef, sizeof(int));
        }
        catch
        {
            // Ignore on older Windows 10 builds that do not support DWM caption color attributes.
        }

        if (!Microsoft.UI.Windowing.AppWindowTitleBar.IsCustomizationSupported())
        {
            return;
        }

        var titleBar = appWindow.TitleBar;
        var bg = isDark
            ? global::Windows.UI.Color.FromArgb(255, 11, 15, 26)
            : global::Windows.UI.Color.FromArgb(255, 244, 246, 251);
        var surfaceAlt = isDark
            ? global::Windows.UI.Color.FromArgb(255, 23, 32, 54)
            : global::Windows.UI.Color.FromArgb(255, 230, 235, 245);
        var pressed = isDark
            ? global::Windows.UI.Color.FromArgb(255, 35, 47, 77)
            : global::Windows.UI.Color.FromArgb(255, 214, 220, 232);
        var text = isDark
            ? global::Windows.UI.Color.FromArgb(255, 248, 250, 252)
            : global::Windows.UI.Color.FromArgb(255, 15, 23, 42);
        var btnText = isDark
            ? global::Windows.UI.Color.FromArgb(255, 203, 213, 225)
            : global::Windows.UI.Color.FromArgb(255, 51, 65, 85);
        var muted = isDark
            ? global::Windows.UI.Color.FromArgb(255, 124, 139, 161)
            : global::Windows.UI.Color.FromArgb(255, 100, 116, 139);

        titleBar.BackgroundColor = bg;
        titleBar.ForegroundColor = text;
        titleBar.InactiveBackgroundColor = bg;
        titleBar.InactiveForegroundColor = muted;

        titleBar.ButtonBackgroundColor = bg;
        titleBar.ButtonForegroundColor = btnText;
        titleBar.ButtonHoverBackgroundColor = surfaceAlt;
        titleBar.ButtonHoverForegroundColor = text;
        titleBar.ButtonPressedBackgroundColor = pressed;
        titleBar.ButtonPressedForegroundColor = text;
        titleBar.ButtonInactiveBackgroundColor = bg;
        titleBar.ButtonInactiveForegroundColor = muted;
    }
#endif

    protected override void OnSleep()
    {
        base.OnSleep();
        _autoLock.OnAppBackgrounded();
    }

    protected override void OnResume()
    {
        base.OnResume();
        _autoLock.RecordActivity();
    }
}
