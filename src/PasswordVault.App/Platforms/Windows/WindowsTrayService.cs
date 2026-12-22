#if WINDOWS
using System.Runtime.InteropServices;
using PasswordVault.App.Pages;

namespace PasswordVault.App.Services;

/// <summary>
/// Manages the Windows notification-area (system tray) icon, minimize-to-tray behavior,
/// and global Ctrl+Shift+V quick-search hotkey using native Win32 APIs (zero extra dependencies).
/// </summary>
public sealed class WindowsTrayService : IDisposable
{
    private const string MinimizeToTrayKey = "MinimizeToTrayOnClose";
    private const uint TrayIconId = 1001;
    private const uint WmAppTray = 0x8001;
    private const uint WmHotkey = 0x0312;
    private const int HotkeyQuickSearchId = 0x5651;
    private const uint ModControl = 0x0002;
    private const uint ModShift = 0x0004;
    private const uint ModNoRepeat = 0x4000;
    private const uint VkV = 0x56;

    private const uint NifMessage = 0x01;
    private const uint NifIcon = 0x02;
    private const uint NifTip = 0x04;
    private const uint NimAdd = 0x00;
    private const uint NimModify = 0x01;
    private const uint NimDelete = 0x02;
    private const uint NimSetVersion = 0x04;
    private const uint NotifyIconVersion4 = 4;

    private const uint WmLButtonUp = 0x0202;
    private const uint WmLButtonDblClk = 0x0203;
    private const uint WmRButtonUp = 0x0205;
    private const uint WmContextMenu = 0x007B;

    private const uint ImageIcon = 1;
    private const uint LrLoadFromFile = 0x0010;
    private const uint LrDefaultSize = 0x0040;

    private const int SwHide = 0;
    private const int SwShow = 5;
    private const int SwRestore = 9;

    private const uint TpmReturnCmd = 0x0100;
    private const uint TpmRightButton = 0x0002;
    private const uint MfString = 0x0000;
    private const uint MfSeparator = 0x0800;

    private const uint CmdOpen = 2001;
    private const uint CmdQuickSearch = 2002;
    private const uint CmdLock = 2003;
    private const uint CmdExit = 2004;

    private delegate IntPtr SubclassProcDelegate(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        nuint uIdSubclass,
        nuint dwRefData);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NotifyIconData
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PointStruct
    {
        public int X;
        public int Y;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NotifyIconData lpData);

    [DllImport("comctl32.dll")]
    private static extern bool SetWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, nuint uIdSubclass, nuint dwRefData);

    [DllImport("comctl32.dll")]
    private static extern bool RemoveWindowSubclass(IntPtr hWnd, SubclassProcDelegate pfnSubclass, nuint uIdSubclass);

    [DllImport("comctl32.dll")]
    private static extern IntPtr DefSubclassProc(IntPtr hWnd, uint uMsg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadImageW(IntPtr hInst, string lpszName, uint uType, int cxDesired, int cyDesired, uint fuLoad);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

    [DllImport("user32.dll")]
    private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr CreatePopupMenu();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, nuint uIDNewItem, string? lpNewItem);

    [DllImport("user32.dll")]
    private static extern uint TrackPopupMenu(IntPtr hMenu, uint uFlags, int x, int y, int nReserved, IntPtr hWnd, IntPtr prcRect);

    [DllImport("user32.dll")]
    private static extern bool DestroyMenu(IntPtr hMenu);

    [DllImport("user32.dll")]
    private static extern bool GetCursorPos(out PointStruct lpPoint);

    private readonly VaultSessionService _session;
    private readonly KeyboardShortcutService _shortcuts;
    private readonly LocalizationService _loc;
    private readonly InactivityAutoLockService _autoLock;
    private readonly SubclassProcDelegate _subclassProc;

    private IntPtr _hwnd;
    private IntPtr _hIcon;
    private bool _trayAdded;
    private bool _hotkeyRegistered;
    private bool _subclassAttached;
    private bool _allowExit;

    public WindowsTrayService(
        VaultSessionService session,
        KeyboardShortcutService shortcuts,
        LocalizationService loc,
        InactivityAutoLockService autoLock)
    {
        _session = session;
        _shortcuts = shortcuts;
        _loc = loc;
        _autoLock = autoLock;
        _subclassProc = WindowSubclassProc;
    }

    public bool MinimizeToTrayOnClose
    {
        get => Preferences.Default.Get(MinimizeToTrayKey, true);
        set => Preferences.Default.Set(MinimizeToTrayKey, value);
    }

    public void Initialize(IntPtr hwnd, Microsoft.UI.Windowing.AppWindow appWindow)
    {
        if (hwnd == IntPtr.Zero) return;

        if (_hwnd == hwnd && _trayAdded)
        {
            return;
        }

        _hwnd = hwnd;

        if (!_subclassAttached)
        {
            _subclassAttached = SetWindowSubclass(hwnd, _subclassProc, 1, 0);
        }

        if (!_hotkeyRegistered)
        {
            _hotkeyRegistered = RegisterHotKey(hwnd, HotkeyQuickSearchId, ModControl | ModShift | ModNoRepeat, VkV);
        }

        string iconPath = Path.Combine(AppContext.BaseDirectory, "vaultiq.ico");
        if (_hIcon == IntPtr.Zero && File.Exists(iconPath))
        {
            _hIcon = LoadImageW(IntPtr.Zero, iconPath, ImageIcon, 32, 32, LrLoadFromFile | LrDefaultSize);
        }

        var nid = new NotifyIconData
        {
            cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
            hWnd = hwnd,
            uID = TrayIconId,
            uFlags = NifMessage | NifTip | (_hIcon != IntPtr.Zero ? NifIcon : 0u),
            uCallbackMessage = WmAppTray,
            hIcon = _hIcon,
            szTip = "Vaultiq — Ctrl+Shift+V"
        };

        _trayAdded = Shell_NotifyIconW(_trayAdded ? NimModify : NimAdd, ref nid);
        if (_trayAdded)
        {
            nid.uTimeoutOrVersion = NotifyIconVersion4;
            _ = Shell_NotifyIconW(NimSetVersion, ref nid);
        }

        appWindow.Closing += (_, args) =>
        {
            if (!_allowExit && MinimizeToTrayOnClose)
            {
                args.Cancel = true;
                HideToTray();
            }
        };
    }

    public void HideToTray()
    {
        if (_hwnd != IntPtr.Zero)
        {
            _ = ShowWindow(_hwnd, SwHide);
        }
    }

    public void RestoreFromTray(bool triggerQuickSearch = false)
    {
        MainThread.BeginInvokeOnMainThread(() =>
        {
            if (_hwnd != IntPtr.Zero)
            {
                _ = ShowWindow(_hwnd, IsIconic(_hwnd) ? SwRestore : SwShow);
                _ = SetForegroundWindow(_hwnd);
            }
        });

        _autoLock.RecordActivity();
        if (triggerQuickSearch)
        {
            TriggerQuickSearch();
        }
    }

    public void TriggerQuickSearch()
    {
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            try
            {
                if (_session.IsUnlocked && Shell.Current is not null)
                {
                    if (Shell.Current.CurrentPage is not VaultListPage)
                    {
                        await Shell.Current.GoToAsync("//VaultListPage");
                    }
                    _shortcuts.Trigger(VaultShortcutAction.QuickSearch);
                }
            }
            catch
            {
                // Best effort when window state is transitioning.
            }
        });
    }

    private void LockFromTray()
    {
        MainThread.BeginInvokeOnMainThread(async () =>
        {
            _session.Lock();
            if (Shell.Current is not null)
            {
                await Shell.Current.GoToAsync("//UnlockPage");
            }
        });
    }

    private void ExitApp()
    {
        _allowExit = true;
        Dispose();
        _session.Lock();
        MainThread.BeginInvokeOnMainThread(() => Application.Current?.Quit());
    }

    private IntPtr WindowSubclassProc(
        IntPtr hWnd,
        uint uMsg,
        IntPtr wParam,
        IntPtr lParam,
        nuint uIdSubclass,
        nuint dwRefData)
    {
        if (uMsg == WmHotkey && wParam.ToInt32() == HotkeyQuickSearchId)
        {
            RestoreFromTray(triggerQuickSearch: true);
            return IntPtr.Zero;
        }

        if (uMsg == WmAppTray)
        {
            uint mouseMsg = (uint)(lParam.ToInt64() & 0xFFFF);
            if (mouseMsg is WmLButtonUp or WmLButtonDblClk)
            {
                RestoreFromTray();
                return IntPtr.Zero;
            }

            if (mouseMsg is WmRButtonUp or WmContextMenu)
            {
                ShowTrayMenu();
                return IntPtr.Zero;
            }
        }

        return DefSubclassProc(hWnd, uMsg, wParam, lParam);
    }

    private void ShowTrayMenu()
    {
        IntPtr hMenu = CreatePopupMenu();
        if (hMenu == IntPtr.Zero) return;

        try
        {
            _ = AppendMenuW(hMenu, MfString, CmdOpen, _loc.T("TrayOpen"));
            _ = AppendMenuW(hMenu, MfString, CmdQuickSearch, _loc.T("TrayQuickSearch"));
            _ = AppendMenuW(hMenu, MfString, CmdLock, _loc.T("TrayLock"));
            _ = AppendMenuW(hMenu, MfSeparator, 0, null);
            _ = AppendMenuW(hMenu, MfString, CmdExit, _loc.T("TrayExit"));

            _ = GetCursorPos(out PointStruct pt);
            _ = SetForegroundWindow(_hwnd);
            uint cmd = TrackPopupMenu(hMenu, TpmReturnCmd | TpmRightButton, pt.X, pt.Y, 0, _hwnd, IntPtr.Zero);
            switch (cmd)
            {
                case CmdOpen:
                    RestoreFromTray();
                    break;
                case CmdQuickSearch:
                    RestoreFromTray(triggerQuickSearch: true);
                    break;
                case CmdLock:
                    LockFromTray();
                    break;
                case CmdExit:
                    ExitApp();
                    break;
            }
        }
        finally
        {
            _ = DestroyMenu(hMenu);
        }
    }

    public void Dispose()
    {
        if (_hwnd != IntPtr.Zero && _hotkeyRegistered)
        {
            _ = UnregisterHotKey(_hwnd, HotkeyQuickSearchId);
            _hotkeyRegistered = false;
        }

        if (_trayAdded && _hwnd != IntPtr.Zero)
        {
            var nid = new NotifyIconData
            {
                cbSize = (uint)Marshal.SizeOf<NotifyIconData>(),
                hWnd = _hwnd,
                uID = TrayIconId
            };
            _ = Shell_NotifyIconW(NimDelete, ref nid);
            _trayAdded = false;
        }

        if (_subclassAttached && _hwnd != IntPtr.Zero)
        {
            _ = RemoveWindowSubclass(_hwnd, _subclassProc, 1);
            _subclassAttached = false;
        }

        if (_hIcon != IntPtr.Zero)
        {
            _ = DestroyIcon(_hIcon);
            _hIcon = IntPtr.Zero;
        }
    }
}
#endif
