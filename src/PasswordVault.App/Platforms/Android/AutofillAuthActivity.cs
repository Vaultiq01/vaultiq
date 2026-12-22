using System.Runtime.Versioning;
using Android.App;
using Android.App.Assist;
using Android.Content;
using Android.Content.PM;
using Android.OS;
using Android.Service.Autofill;
using Android.Views.Autofill;
using AndroidX.AppCompat.App;
using PasswordVault.App.Services;

namespace PasswordVault.App.Platforms.Android;

/// <summary>
/// Handles biometric unlock when Android Autofill requests credentials while the vault is locked.
/// </summary>
[SupportedOSPlatform("android26.0")]
[Activity(
    Name = "com.vaultiq.app.AutofillAuthActivity",
    Exported = false,
    Theme = "@style/Theme.AppCompat.NoActionBar",
    LaunchMode = LaunchMode.SingleTop,
    ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation)]
public sealed class AutofillAuthActivity : AppCompatActivity
{
    public const string ExtraDomain = "vaultiq_autofill_domain";
    public const string ExtraPackage = "vaultiq_autofill_package";

    protected override async void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        ScreenCaptureProtectionService.ApplyToAndroidActivity(this);

        var session = IPlatformApplication.Current?.Services.GetService<VaultSessionService>();
        var biometrics = IPlatformApplication.Current?.Services.GetService<IBiometricVaultService>();
        if (session is null || biometrics is null)
        {
            SetResult(Result.Canceled);
            Finish();
            return;
        }

        try
        {
            if (!session.IsUnlocked)
            {
                bool enrolled = await biometrics.IsAvailableAsync() && await biometrics.IsEnrolledAsync();
                if (!enrolled)
                {
                    // Fall back to main app unlock screen if biometrics aren't configured.
                    StartActivity(new Intent(this, typeof(MainActivity)));
                    SetResult(Result.Canceled);
                    Finish();
                    return;
                }

                // Temporarily use this FragmentActivity as current activity for BiometricPrompt.
                VaultUnlockResult unlockResult = await UnlockViaThisActivityAsync(session, biometrics);
                if (unlockResult != VaultUnlockResult.Unlocked)
                {
                    if (unlockResult == VaultUnlockResult.RequiresGoogleAuthenticator)
                    {
                        StartActivity(new Intent(this, typeof(MainActivity)));
                    }
                    SetResult(Result.Canceled);
                    Finish();
                    return;
                }
            }

            AssistStructure? structure = GetAssistStructureCompat(Intent);
            if (structure is null)
            {
                SetResult(Result.Canceled);
                Finish();
                return;
            }

            var form = VaultiqAutofillService.ParseAssistStructure(structure);
            FillResponse? response = VaultiqAutofillService.BuildUnlockedFillResponse(this, session, form);
            if (response is null)
            {
                SetResult(Result.Canceled);
                Finish();
                return;
            }

            var replyIntent = new Intent();
            replyIntent.PutExtra(AutofillManager.ExtraAuthenticationResult, response);
            SetResult(Result.Ok, replyIntent);
        }
        catch
        {
            SetResult(Result.Canceled);
        }
        finally
        {
            AndroidBiometricVaultService.OverrideHostActivity = null;
        }

        Finish();
    }

    private Task<VaultUnlockResult> UnlockViaThisActivityAsync(
        VaultSessionService session,
        IBiometricVaultService biometrics)
    {
        AndroidBiometricVaultService.OverrideHostActivity = new WeakReference<AndroidX.Fragment.App.FragmentActivity>(this);
        return session.UnlockWithBiometricsAsync();
    }

    private static AssistStructure? GetAssistStructureCompat(Intent? intent)
    {
        if (intent is null) return null;
        if (OperatingSystem.IsAndroidVersionAtLeast(33))
        {
            return intent.GetParcelableExtra(AutofillManager.ExtraAssistStructure, Java.Lang.Class.FromType(typeof(AssistStructure))) as AssistStructure;
        }
#pragma warning disable CA1422
        return intent.GetParcelableExtra(AutofillManager.ExtraAssistStructure) as AssistStructure;
#pragma warning restore CA1422
    }
}
