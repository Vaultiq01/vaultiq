namespace PasswordVault.App.Services;

/// <summary>
/// Platform-native interactive save dialog for Vaultiq Cold Key recovery files
/// (Android Storage Access Framework USB-C OTG / Files, Windows FileSavePicker).
/// </summary>
public interface IColdKeyStorageService
{
    /// <summary>
    /// Prompts the user to save <paramref name="coldFileBytes"/> using the OS file picker.
    /// Returns the saved location/name on success, or null if the user cancelled.
    /// </summary>
    Task<string?> SaveColdKeyInteractiveAsync(string suggestedFileName, byte[] coldFileBytes);
}
