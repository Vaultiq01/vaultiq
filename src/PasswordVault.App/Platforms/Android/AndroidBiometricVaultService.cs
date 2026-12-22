using Android.Security.Keystore;
using AndroidX.Biometric;
using AndroidX.Core.Content;
using AndroidX.Fragment.App;
using Java.Security;
using Javax.Crypto;
using Javax.Crypto.Spec;
using PasswordVault.App.Services;

namespace PasswordVault.App.Platforms.Android;

/// <summary>
/// Hardware-backed Android fingerprint / biometric DEK wrapper using AndroidKeyStore + BiometricPrompt.
/// </summary>
public sealed class AndroidBiometricVaultService : IBiometricVaultService
{
    private const string KeyAlias = "PasswordVaultBiometricDekKey_v1";
    private const string AndroidKeyStoreName = "AndroidKeyStore";
    private const string CipherTransformation = "AES/GCM/NoPadding";
    private const int GcmIvLength = 12;
    private const int GcmTagLengthBits = 128;

    private readonly string _wrappedDekPath = Path.Combine(FileSystem.AppDataDirectory, "biometric_dek.bin");
    internal static WeakReference<FragmentActivity>? OverrideHostActivity { get; set; }

    public string ProviderDisplayName => "Fingeravtryck";

    public Task<bool> IsAvailableAsync()
    {
        var context = Platform.CurrentActivity ?? global::Android.App.Application.Context;
        var manager = BiometricManager.From(context);
        int canAuth = manager.CanAuthenticate(BiometricManager.Authenticators.BiometricStrong);
        return Task.FromResult(canAuth == BiometricManager.BiometricSuccess);
    }

    public Task<bool> IsEnrolledAsync()
    {
        return Task.FromResult(File.Exists(_wrappedDekPath) && KeyExists());
    }

    public async Task EnrollDekAsync(byte[] dek, string promptMessage)
    {
        ArgumentNullException.ThrowIfNull(dek);
        if (dek.Length != 32)
        {
            throw new ArgumentException("DEK must be 32 bytes.", nameof(dek));
        }

        EnsureKeyCreated();
        Cipher cipher = CreateCipher(CipherMode.EncryptMode, iv: null);

        Cipher? authenticatedCipher = await AuthenticateWithBiometricPromptAsync(
            cipher,
            "Aktivera fingeravtryck",
            promptMessage).ConfigureAwait(false);

        if (authenticatedCipher is null)
        {
            throw new OperationCanceledException("Biometrisk autentisering avbröts.");
        }

        byte[] iv = authenticatedCipher.GetIV()
            ?? throw new System.Security.Cryptography.CryptographicException("AndroidKeyStore did not return an IV.");
        byte[] ciphertext = authenticatedCipher.DoFinal(dek)
            ?? throw new System.Security.Cryptography.CryptographicException("Encryption failed.");

        byte[] blob = new byte[1 + iv.Length + ciphertext.Length];
        blob[0] = (byte)iv.Length;
        Buffer.BlockCopy(iv, 0, blob, 1, iv.Length);
        Buffer.BlockCopy(ciphertext, 0, blob, 1 + iv.Length, ciphertext.Length);

        await File.WriteAllBytesAsync(_wrappedDekPath, blob).ConfigureAwait(false);
    }

    public async Task<byte[]?> UnlockDekAsync(string promptMessage)
    {
        if (!File.Exists(_wrappedDekPath) || !KeyExists())
        {
            return null;
        }

        byte[] blob = await File.ReadAllBytesAsync(_wrappedDekPath).ConfigureAwait(false);
        if (blob.Length < 2 + GcmIvLength)
        {
            await ClearEnrollmentAsync().ConfigureAwait(false);
            return null;
        }

        int ivLen = blob[0];
        if (ivLen <= 0 || blob.Length <= 1 + ivLen)
        {
            await ClearEnrollmentAsync().ConfigureAwait(false);
            return null;
        }

        byte[] iv = new byte[ivLen];
        byte[] ciphertext = new byte[blob.Length - 1 - ivLen];
        Buffer.BlockCopy(blob, 1, iv, 0, ivLen);
        Buffer.BlockCopy(blob, 1 + ivLen, ciphertext, 0, ciphertext.Length);

        Cipher cipher;
        try
        {
            cipher = CreateCipher(CipherMode.DecryptMode, iv);
        }
        catch (KeyPermanentlyInvalidatedException)
        {
            // Fingerprints changed on the device: require master password re-enrollment.
            await ClearEnrollmentAsync().ConfigureAwait(false);
            throw new InvalidOperationException("Enhetens fingeravtryck har ändrats. Lås upp med huvudlösenord och aktivera fingeravtryck igen.");
        }

        Cipher? authenticatedCipher = await AuthenticateWithBiometricPromptAsync(
            cipher,
            "Lås upp valvet",
            promptMessage).ConfigureAwait(false);

        if (authenticatedCipher is null)
        {
            return null;
        }

        return authenticatedCipher.DoFinal(ciphertext);
    }

    public Task ClearEnrollmentAsync()
    {
        if (File.Exists(_wrappedDekPath))
        {
            File.Delete(_wrappedDekPath);
        }

        try
        {
            KeyStore ks = KeyStore.GetInstance(AndroidKeyStoreName)!;
            ks.Load(null);
            if (ks.ContainsAlias(KeyAlias))
            {
                ks.DeleteEntry(KeyAlias);
            }
        }
        catch
        {
            // Ignore keystore deletion errors.
        }

        return Task.CompletedTask;
    }

    private static bool KeyExists()
    {
        try
        {
            KeyStore ks = KeyStore.GetInstance(AndroidKeyStoreName)!;
            ks.Load(null);
            return ks.ContainsAlias(KeyAlias);
        }
        catch
        {
            return false;
        }
    }

    private static void EnsureKeyCreated()
    {
        KeyStore ks = KeyStore.GetInstance(AndroidKeyStoreName)!;
        ks.Load(null);
        if (ks.ContainsAlias(KeyAlias))
        {
            ks.DeleteEntry(KeyAlias);
        }

        var keyGen = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, AndroidKeyStoreName)!;
        var spec = new KeyGenParameterSpec.Builder(
                KeyAlias,
                KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
            .SetBlockModes(KeyProperties.BlockModeGcm)
            .SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)
            .SetKeySize(256)
            .SetUserAuthenticationRequired(true)
            .Build();

        keyGen.Init(spec);
        keyGen.GenerateKey();
    }

    private static Cipher CreateCipher(CipherMode mode, byte[]? iv)
    {
        KeyStore ks = KeyStore.GetInstance(AndroidKeyStoreName)!;
        ks.Load(null);
        IKey key = ks.GetKey(KeyAlias, null)
            ?? throw new InvalidOperationException("Biometric key not found in AndroidKeyStore.");

        Cipher cipher = Cipher.GetInstance(CipherTransformation)!;
        if (mode == CipherMode.EncryptMode)
        {
            cipher.Init(CipherMode.EncryptMode, key);
        }
        else
        {
            var spec = new GCMParameterSpec(GcmTagLengthBits, iv!);
            cipher.Init(CipherMode.DecryptMode, key, spec);
        }

        return cipher;
    }

    private static Task<Cipher?> AuthenticateWithBiometricPromptAsync(
        Cipher cipher,
        string title,
        string subtitle)
    {
        var tcs = new TaskCompletionSource<Cipher?>();

        MainThread.BeginInvokeOnMainThread(() =>
        {
            FragmentActivity? activity = null;
            if (OverrideHostActivity is not null &&
                OverrideHostActivity.TryGetTarget(out FragmentActivity? overrideActivity) &&
                !overrideActivity.IsFinishing &&
                !overrideActivity.IsDestroyed)
            {
                activity = overrideActivity;
            }
            else
            {
                activity = Platform.CurrentActivity as FragmentActivity;
            }

            if (activity is null)
            {
                tcs.TrySetException(new InvalidOperationException("Ingen aktiv Android-vy hittades för biometri."));
                return;
            }

            var executor = ContextCompat.GetMainExecutor(activity)
                ?? throw new InvalidOperationException("Kunde inte hämta Android main executor.");
            var callback = new BiometricAuthCallback(tcs);
            var prompt = new BiometricPrompt(activity, executor, callback);

            var promptInfo = new BiometricPrompt.PromptInfo.Builder()
                .SetTitle(title)
                .SetSubtitle(subtitle)
                .SetNegativeButtonText("Använd huvudlösenord")
                .SetAllowedAuthenticators(BiometricManager.Authenticators.BiometricStrong)
                .Build();

            prompt.Authenticate(promptInfo, new BiometricPrompt.CryptoObject(cipher));
        });

        return tcs.Task;
    }

    private sealed class BiometricAuthCallback(TaskCompletionSource<Cipher?> tcs) : BiometricPrompt.AuthenticationCallback
    {
        public override void OnAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result)
        {
            base.OnAuthenticationSucceeded(result);
            tcs.TrySetResult(result.CryptoObject?.Cipher);
        }

        public override void OnAuthenticationError(int errorCode, Java.Lang.ICharSequence errString)
        {
            base.OnAuthenticationError(errorCode, errString);
            // User cancelled or pressed negative button.
            if (errorCode is BiometricPrompt.ErrorUserCanceled or BiometricPrompt.ErrorNegativeButton or BiometricPrompt.ErrorCanceled)
            {
                tcs.TrySetResult(null);
                return;
            }

            tcs.TrySetException(new InvalidOperationException(errString?.ToString() ?? "Biometrisk autentisering misslyckades."));
        }

        public override void OnAuthenticationFailed()
        {
            base.OnAuthenticationFailed();
            // Do not complete here: Android allows multiple finger retry attempts.
        }
    }
}
