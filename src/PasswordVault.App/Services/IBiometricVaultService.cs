namespace PasswordVault.App.Services;

/// <summary>
/// Platform-specific hardware-backed biometric wrapper around the vault DEK
/// (Android Keystore + BiometricPrompt on Android, Windows Hello + DPAPI on Windows).
/// </summary>
public interface IBiometricVaultService
{
    string ProviderDisplayName { get; }
    Task<bool> IsAvailableAsync();
    Task<bool> IsEnrolledAsync();
    Task EnrollDekAsync(byte[] dek, string promptMessage);
    Task<byte[]?> UnlockDekAsync(string promptMessage);
    Task ClearEnrollmentAsync();
}
