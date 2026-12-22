using PasswordVault.App.Services;
using PasswordVault.Core.Crypto;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace PasswordVault.App.Platforms.Windows;

/// <summary>
/// Windows native Save dialog fallback when the user wants to pick a custom folder or USB drive manually.
/// </summary>
public sealed class WindowsColdKeyStorageService : IColdKeyStorageService
{
    public async Task<string?> SaveColdKeyInteractiveAsync(string suggestedFileName, byte[] coldFileBytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(suggestedFileName);
        ArgumentNullException.ThrowIfNull(coldFileBytes);

        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.ComputerFolder,
            SuggestedFileName = Path.GetFileNameWithoutExtension(suggestedFileName)
        };
        picker.FileTypeChoices.Add("Vaultiq Cold Key", [ColdKeyService.ColdFileExtension]);

        var mauiWindow = Application.Current?.Windows.FirstOrDefault()?.Handler?.PlatformView as Microsoft.UI.Xaml.Window;
        if (mauiWindow is not null)
        {
            IntPtr hwnd = WindowNative.GetWindowHandle(mauiWindow);
            InitializeWithWindow.Initialize(picker, hwnd);
        }

        var file = await picker.PickSaveFileAsync();
        if (file is null)
        {
            return null;
        }

        await File.WriteAllBytesAsync(file.Path, coldFileBytes).ConfigureAwait(false);
        return file.Path;
    }
}
