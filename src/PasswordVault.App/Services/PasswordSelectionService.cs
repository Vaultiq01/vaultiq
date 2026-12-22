namespace PasswordVault.App.Services;

/// <summary>
/// Allows the password generator page to return a chosen password back to an entry editor.
/// </summary>
public sealed class PasswordSelectionService
{
    public Action<string>? OnPasswordSelected { get; set; }
}
