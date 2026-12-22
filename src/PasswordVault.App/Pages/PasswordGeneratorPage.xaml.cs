using PasswordVault.App.Services;
using PasswordVault.Core.Security;

namespace PasswordVault.App.Pages;

public partial class PasswordGeneratorPage : ContentPage
{
    private readonly PasswordGeneratorService _generator;
    private readonly PasswordSelectionService _selection;
    private readonly InactivityAutoLockService _autoLock;
    private readonly LocalizationService _loc;
    private readonly bool _isInitialized;
    private bool _isPassphraseMode;
    private string _currentValue = string.Empty;

    public PasswordGeneratorPage(
        PasswordGeneratorService generator,
        PasswordSelectionService selection,
        InactivityAutoLockService autoLock,
        LocalizationService loc)
    {
        InitializeComponent();
        _generator = generator;
        _selection = selection;
        _autoLock = autoLock;
        _loc = loc;
        _isInitialized = true;
    }

    protected override void OnAppearing()
    {
        base.OnAppearing();
        Title = _loc.T("GeneratorTitle");
        PasswordModeButton.Text = _loc.T("PasswordTab");
        PassphraseModeButton.Text = _loc.T("PassphraseTab");
        UsePasswordButton.Text = _loc.T("UsePasswordBtn");
        UsePasswordButton.IsVisible = _selection.OnPasswordSelected is not null;
        UpdateModeButtons();
        Regenerate();
    }

    protected override void OnDisappearing()
    {
        base.OnDisappearing();
        _selection.OnPasswordSelected = null;
    }

    private void OnPasswordModeClicked(object? sender, EventArgs e)
    {
        _isPassphraseMode = false;
        UpdateModeButtons();
        Regenerate();
    }

    private void OnPassphraseModeClicked(object? sender, EventArgs e)
    {
        _isPassphraseMode = true;
        UpdateModeButtons();
        Regenerate();
    }

    private void OnOptionChanged(object? sender, EventArgs e)
    {
        if (!_isInitialized) return;
        if (!_isPassphraseMode &&
            !UpperSwitch.IsToggled &&
            !LowerSwitch.IsToggled &&
            !DigitsSwitch.IsToggled &&
            !SymbolsSwitch.IsToggled)
        {
            LowerSwitch.IsToggled = true;
        }

        Regenerate();
    }

    private void OnRegenerateClicked(object? sender, EventArgs e)
    {
        CopyFeedbackLabel.IsVisible = false;
        Regenerate();
    }

    private async void OnCopyClicked(object? sender, EventArgs e)
    {
        if (string.IsNullOrEmpty(_currentValue)) return;
        await ClipboardHelper.CopyWithAutoClearAsync(_currentValue, isSensitive: true, clearAfterSeconds: 30);
        CopyFeedbackLabel.Text = "Kopierat till urklipp (rensas automatiskt om 30s).";
        CopyFeedbackLabel.IsVisible = true;
    }

    private async void OnUsePasswordClicked(object? sender, EventArgs e)
    {
        var callback = _selection.OnPasswordSelected;
        _selection.OnPasswordSelected = null;
        callback?.Invoke(_currentValue);
        await Shell.Current.GoToAsync("..");
    }

    private void UpdateModeButtons()
    {
        PasswordOptionsPanel.IsVisible = !_isPassphraseMode;
        PassphraseOptionsPanel.IsVisible = _isPassphraseMode;

        var primary = (Color)Application.Current!.Resources["Primary"];
        var primaryText = (Color)Application.Current!.Resources["PrimaryDarkText"];
        var surface = (Color)Application.Current!.Resources["VaultSurface"];
        var text = (Color)Application.Current!.Resources["VaultText"];

        PasswordModeButton.BackgroundColor = !_isPassphraseMode ? primary : surface;
        PasswordModeButton.TextColor = !_isPassphraseMode ? primaryText : text;
        PassphraseModeButton.BackgroundColor = _isPassphraseMode ? primary : surface;
        PassphraseModeButton.TextColor = _isPassphraseMode ? primaryText : text;
    }

    private void Regenerate()
    {
        _autoLock.RecordActivity();
        if (_isPassphraseMode)
        {
            int wordCount = (int)Math.Round(WordCountSlider.Value);
            WordCountLabel.Text = wordCount.ToString();
            _currentValue = _generator.GeneratePassphrase(new PassphraseOptions(
                WordCount: wordCount,
                Separator: "-",
                CapitalizeWords: CapitalizeSwitch.IsToggled,
                AppendDigit: AppendDigitSwitch.IsToggled));
        }
        else
        {
            int length = (int)Math.Round(LengthSlider.Value);
            LengthValueLabel.Text = length.ToString();
            _currentValue = _generator.GeneratePassword(new PasswordGeneratorOptions(
                Length: length,
                IncludeUppercase: UpperSwitch.IsToggled,
                IncludeLowercase: LowerSwitch.IsToggled,
                IncludeDigits: DigitsSwitch.IsToggled,
                IncludeSymbols: SymbolsSwitch.IsToggled,
                ExcludeAmbiguous: AmbiguousSwitch.IsToggled));
        }

        OutputLabel.Text = _currentValue;
        PasswordStrengthResult strength = _generator.EstimateStrength(_currentValue);
        StrengthBar.Progress = strength.Score / 100.0;
        StrengthLabel.Text = $"Styrka: {strength.Label} ({strength.EntropyBits} bitar entropi)";
    }
}
