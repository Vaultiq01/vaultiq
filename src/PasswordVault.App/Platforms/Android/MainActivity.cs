using Android.App;
using Android.Content.PM;
using Android.OS;
using PasswordVault.App.Platforms.Android;
using PasswordVault.App.Services;

namespace PasswordVault.App;

[Activity(Theme = "@style/Maui.SplashTheme", MainLauncher = true, LaunchMode = LaunchMode.SingleTop, ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public class MainActivity : MauiAppCompatActivity
{
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        AndroidColdKeyStorageService.RegisterActivity(this);
        ScreenCaptureProtectionService.ApplyToAndroidActivity(this);
    }

    protected override void OnResume()
    {
        base.OnResume();
        ScreenCaptureProtectionService.ApplyToAndroidActivity(this);
    }
}
