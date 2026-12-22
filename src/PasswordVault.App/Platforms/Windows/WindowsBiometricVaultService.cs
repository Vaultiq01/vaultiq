using System.Security.Cryptography;
using PasswordVault.App.Services;
using Windows.Security.Credentials.UI;

namespace PasswordVault.App.Platforms.Windows;

/// <summary>
/// Protects the vault DEK on Windows using Windows Hello verification + CurrentUser DPAPI encryption.
/// </summary>
public sealed class WindowsBiometricVaultService : IBiometricVaultService
{
    private static readonly byte[] DpapiEntropy = "PasswordVault-WinHello-v1"u8.ToArray();
    private readonly string _wrappedDekPath = Path.Combine(FileSystem.AppDataDirectory, "biometric_dek.bin");

    public string ProviderDisplayName => "Windows Hello";

    public async Task<bool> IsAvailableAsync()
    {
        try
        {
            var availability = await UserConsentVerifier.CheckAvailabilityAsync();
            return availability == UserConsentVerifierAvailability.Available;
        }
        catch
        {
            return false;
        }
    }

    public Task<bool> IsEnrolledAsync()
    {
        return Task.FromResult(File.Exists(_wrappedDekPath));
    }

    public async Task EnrollDekAsync(byte[] dek, string promptMessage)
    {
        ArgumentNullException.ThrowIfNull(dek);
        if (dek.Length != 32)
        {
            throw new ArgumentException("DEK must be 32 bytes.", nameof(dek));
        }

        var result = await MainThread.InvokeOnMainThreadAsync(async () =>
            await UserConsentVerifier.RequestVerificationAsync(promptMessage));

        if (result != UserConsentVerificationResult.Verified)
        {
            throw new OperationCanceledException("Windows Hello-verifiering avbröts eller misslyckades.");
        }

        byte[] protectedBytes = ProtectedData.Protect(dek, DpapiEntropy, DataProtectionScope.CurrentUser);
        await File.WriteAllBytesAsync(_wrappedDekPath, protectedBytes).ConfigureAwait(false);
    }

    public async Task<byte[]?> UnlockDekAsync(string promptMessage)
    {
        if (!File.Exists(_wrappedDekPath))
        {
            return null;
        }

        var result = await MainThread.InvokeOnMainThreadAsync(async () =>
            await UserConsentVerifier.RequestVerificationAsync(promptMessage));

        if (result != UserConsentVerificationResult.Verified)
        {
            return null;
        }

        byte[] protectedBytes = await File.ReadAllBytesAsync(_wrappedDekPath).ConfigureAwait(false);
        return ProtectedData.Unprotect(protectedBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
    }

    public Task ClearEnrollmentAsync()
    {
        if (File.Exists(_wrappedDekPath))
        {
            File.Delete(_wrappedDekPath);
        }

        return Task.CompletedTask;
    }
}
