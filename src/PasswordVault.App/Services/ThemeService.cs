namespace PasswordVault.App.Services;

/// <summary>
/// Manages application Dark, Light, and System themes and updates live MAUI color resources.
/// </summary>
public sealed class ThemeService
{
    private const string ThemePreferenceKey = "AppThemePreference";

    public const string DarkCode = "dark";
    public const string LightCode = "light";
    public const string SystemCode = "system";

    private static readonly IReadOnlyDictionary<string, string> DarkColors = new Dictionary<string, string>
    {
        ["Primary"] = "#6366F1",
        ["PrimaryDark"] = "#818CF8",
        ["Secondary"] = "#101626",
        ["SecondaryDarkText"] = "#E2E8F0",
        ["Tertiary"] = "#06B6D4",
        ["TertiaryGlow"] = "#22D3EE",
        ["Success"] = "#10B981",
        ["SuccessGlow"] = "#34D399",
        ["Warning"] = "#F59E0B",
        ["Danger"] = "#F43F5E",

        ["VaultBackground"] = "#0B0F1A",
        ["VaultSidebar"] = "#0F1422",
        ["VaultSurface"] = "#141B2D",
        ["VaultSurfaceAlt"] = "#1B233B",
        ["VaultCodeSurface"] = "#080C15",
        ["VaultNavActiveBg"] = "#1E2646",
        ["VaultNavActiveBorder"] = "#5360AD",
        ["VaultTealBadgeBg"] = "#0F2A3A",
        ["VaultTealBadgeBorder"] = "#1D4C64",
        ["VaultBorder"] = "#212A42",
        ["VaultBorderStrong"] = "#2F3C5E",
        ["VaultText"] = "#F8FAFC",
        ["VaultSecondaryText"] = "#CBD5E1",
        ["VaultMutedText"] = "#8B9BB4"
    };

    private static readonly IReadOnlyDictionary<string, string> LightColors = new Dictionary<string, string>
    {
        ["Primary"] = "#4F46E5",
        ["PrimaryDark"] = "#4F46E5",
        ["Secondary"] = "#E2E8F0",
        ["SecondaryDarkText"] = "#0F172A",
        ["Tertiary"] = "#0891B2",
        ["TertiaryGlow"] = "#0E7490",
        ["Success"] = "#059669",
        ["SuccessGlow"] = "#047857",
        ["Warning"] = "#D97706",
        ["Danger"] = "#E11D48",

        ["VaultBackground"] = "#F4F6FB",
        ["VaultSidebar"] = "#EBEEF6",
        ["VaultSurface"] = "#FFFFFF",
        ["VaultSurfaceAlt"] = "#EEF2F8",
        ["VaultCodeSurface"] = "#E2E8F0",
        ["VaultNavActiveBg"] = "#E0E7FF",
        ["VaultNavActiveBorder"] = "#6366F1",
        ["VaultTealBadgeBg"] = "#E0F2FE",
        ["VaultTealBadgeBorder"] = "#7DD3FC",
        ["VaultBorder"] = "#D6DCE8",
        ["VaultBorderStrong"] = "#BAC4D8",
        ["VaultText"] = "#0F172A",
        ["VaultSecondaryText"] = "#334155",
        ["VaultMutedText"] = "#64748B"
    };

    private static readonly (string ColorKey, string BrushKey)[] BrushMappings =
    [
        ("Primary", "PrimaryBrush"),
        ("Secondary", "SecondaryBrush"),
        ("Tertiary", "TertiaryBrush"),
        ("Success", "SuccessBrush"),
        ("Warning", "WarningBrush"),
        ("Danger", "DangerBrush"),
        ("VaultBorder", "VaultBorderBrush"),
        ("VaultBorderStrong", "VaultBorderStrongBrush"),
        ("VaultNavActiveBorder", "VaultNavActiveBorderBrush"),
        ("VaultTealBadgeBorder", "VaultTealBadgeBorderBrush")
    ];

    private Application? _app;

    public string Preference { get; private set; }
    public bool IsDarkEffective { get; private set; } = true;

    public event Action? ThemeChanged;

    public ThemeService()
    {
        string saved = Preferences.Default.Get(ThemePreferenceKey, DarkCode);
        Preference = NormalizePreference(saved);
    }

    public void Initialize(Application app)
    {
        _app = app;
        app.RequestedThemeChanged += OnPlatformRequestedThemeChanged;
        ApplyThemeInternal(app, notifyListeners: false);
    }

    public int GetSelectedOptionIndex() => Preference switch
    {
        DarkCode => 0,
        LightCode => 1,
        SystemCode => 2,
        _ => 0
    };

    public static string CodeFromIndex(int index) => index switch
    {
        0 => DarkCode,
        1 => LightCode,
        2 => SystemCode,
        _ => DarkCode
    };

    public void SetThemePreference(string preferenceCode)
    {
        string normalized = NormalizePreference(preferenceCode);
        bool changed = Preference != normalized;
        Preference = normalized;
        Preferences.Default.Set(ThemePreferenceKey, normalized);

        if (_app is not null)
        {
            ApplyThemeInternal(_app, notifyListeners: changed);
        }
        else if (changed)
        {
            ThemeChanged?.Invoke();
        }
    }

    private void OnPlatformRequestedThemeChanged(object? sender, AppThemeChangedEventArgs e)
    {
        if (_app is not null && Preference == SystemCode)
        {
            ApplyThemeInternal(_app, notifyListeners: true);
        }
    }

    private void ApplyThemeInternal(Application app, bool notifyListeners)
    {
        app.UserAppTheme = Preference switch
        {
            DarkCode => AppTheme.Dark,
            LightCode => AppTheme.Light,
            _ => AppTheme.Unspecified
        };

        bool nextDark = Preference switch
        {
            DarkCode => true,
            LightCode => false,
            _ => app.RequestedTheme != AppTheme.Light
        };

        bool effectiveChanged = IsDarkEffective != nextDark;
        IsDarkEffective = nextDark;

        var palette = nextDark ? DarkColors : LightColors;
        var resources = app.Resources;

        foreach ((string key, string hex) in palette)
        {
            resources[key] = Color.FromArgb(hex);
        }

        foreach ((string colorKey, string brushKey) in BrushMappings)
        {
            if (resources[colorKey] is Color color)
            {
                resources[brushKey] = new SolidColorBrush(color);
            }
        }

        resources["AvatarGradientBrush"] = new LinearGradientBrush(
            [
                new GradientStop(Color.FromArgb(nextDark ? "#252B52" : "#E0E7FF"), 0.0f),
                new GradientStop(Color.FromArgb(nextDark ? "#122C3F" : "#CFFAFE"), 1.0f)
            ],
            new Point(0, 0),
            new Point(1, 1));

        if (notifyListeners || effectiveChanged)
        {
            ThemeChanged?.Invoke();
        }
    }

    private static string NormalizePreference(string? raw)
    {
        return raw?.Trim().ToLowerInvariant() switch
        {
            LightCode => LightCode,
            SystemCode => SystemCode,
            _ => DarkCode
        };
    }
}
