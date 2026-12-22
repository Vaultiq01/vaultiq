namespace PasswordVault.App.Services;

public enum VaultShortcutAction
{
    FocusSearch,
    QuickSearch,
    NewEntry,
    LockVault
}

/// <summary>
/// Dispatches Windows keyboard shortcuts (Ctrl+F, Ctrl+Shift+V, Ctrl+N, Ctrl+L) to active vault pages.
/// </summary>
public sealed class KeyboardShortcutService
{
    public event Action<VaultShortcutAction>? ShortcutTriggered;

    public void Trigger(VaultShortcutAction action) => ShortcutTriggered?.Invoke(action);
}
