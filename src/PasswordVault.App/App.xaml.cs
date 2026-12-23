using System.Runtime.InteropServices;
using PasswordVault.App.Services;

namespace PasswordVault.App;

public partial class App : Application
{
    private readonly InactivityAutoLockService _autoLock;
    private readonly KeyboardShortcutService _shortcuts;
    private readonly ScreenCaptureProtectionService _screenProtection;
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
        IServiceProvider services)
    {
        InitializeComponent();
        UserAppTheme = AppTheme.Dark;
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
                ApplyDarkWindowsTitleBar(hwnd, appWindow);
                _screenProtection.ApplyToWindowsHandle(hwnd);
                _tray.Initialize(hwnd, appWindow);
                _browserBridge.EnsureStarted();

                if (winuiWindow.Content is Microsoft.UI.Xaml.FrameworkElement rootFe)
                {
                    rootFe.RequestedTheme = Microsoft.UI.Xaml.ElementTheme.Dark;
                }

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
    private static void ApplyDarkWindowsTitleBar(IntPtr hwnd, Microsoft.UI.Windowing.AppWindow appWindow)
    {
        try
        {
            int useDarkMode = 1;
            _ = DwmSetWindowAttribute(hwnd, 20, ref useDarkMode, sizeof(int));

            // DWMWA_BORDER_COLOR = 34, DWMWA_CAPTION_COLOR = 35, DWMWA_TEXT_COLOR = 36 (COLORREF = 0x00BBGGRR)
            int captionColorRef = 0x001A0F0B; // #0B0F1A
            int textColorRef = 0x00FCFAF8;    // #F8FAFC
            int borderColorRef = 0x004D2F23;  // #232F4D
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
        var obsidian = global::Windows.UI.Color.FromArgb(255, 11, 15, 26);   // #0B0F1A
        var surfaceAlt = global::Windows.UI.Color.FromArgb(255, 23, 32, 54); // #172036
        var pressed = global::Windows.UI.Color.FromArgb(255, 35, 47, 77);    // #232F4D
        var text = global::Windows.UI.Color.FromArgb(255, 248, 250, 252);    // #F8FAFC
        var btnText = global::Windows.UI.Color.FromArgb(255, 203, 213, 225); // #CBD5E1
        var muted = global::Windows.UI.Color.FromArgb(255, 124, 139, 161);   // #7C8BA1

        titleBar.BackgroundColor = obsidian;
        titleBar.ForegroundColor = text;
        titleBar.InactiveBackgroundColor = obsidian;
        titleBar.InactiveForegroundColor = muted;

        titleBar.ButtonBackgroundColor = obsidian;
        titleBar.ButtonForegroundColor = btnText;
        titleBar.ButtonHoverBackgroundColor = surfaceAlt;
        titleBar.ButtonHoverForegroundColor = text;
        titleBar.ButtonPressedBackgroundColor = pressed;
        titleBar.ButtonPressedForegroundColor = text;
        titleBar.ButtonInactiveBackgroundColor = obsidian;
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
