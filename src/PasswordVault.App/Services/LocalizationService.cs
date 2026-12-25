using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PasswordVault.App.Services;

[JsonSerializable(typeof(Dictionary<string, Dictionary<string, string>>))]
internal partial class LocalizationJsonContext : JsonSerializerContext
{
}

public sealed record LanguageOption(string Code, string DisplayName);

/// <summary>
/// Provides multi-language UI localization with OS language auto-detection across major European languages.
/// </summary>
public sealed class LocalizationService
{
    private const string LanguageKey = "AppLanguage";

    public static IReadOnlyList<LanguageOption> SupportedOptions { get; } = new LanguageOption[]
    {
        new("", "Auto (System)"),
        new("sv", "Svenska"),
        new("en", "English"),
        new("nl", "Nederlands"),
        new("de", "Deutsch"),
        new("fr", "Français"),
        new("es", "Español"),
        new("it", "Italiano"),
        new("pt", "Português"),
        new("pl", "Polski"),
        new("no", "Norsk"),
        new("da", "Dansk")
    };

    private static readonly Dictionary<string, Dictionary<string, string>> ExtraDictionaries = LoadExtraDictionaries();

    private string _preferenceCode;
    private string _currentLanguage;

    public LocalizationService()
    {
        string saved = Preferences.Default.Get(LanguageKey, string.Empty);
        _preferenceCode = NormalizeSavedPreference(saved);
        _currentLanguage = string.IsNullOrEmpty(_preferenceCode)
            ? ResolveSystemLanguage()
            : _preferenceCode;
    }

    public string PreferenceCode => _preferenceCode;

    public string CurrentLanguage
    {
        get => _currentLanguage;
        set => SetLanguagePreference(value);
    }

    public bool IsEnglish => _currentLanguage == "en";

    public event Action? LanguageChanged;

    public int GetSelectedOptionIndex()
    {
        for (int i = 0; i < SupportedOptions.Count; i++)
        {
            if (string.Equals(SupportedOptions[i].Code, _preferenceCode, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }
        return 0;
    }

    public void SetLanguagePreference(string code)
    {
        string normalizedPref = NormalizeSavedPreference(code);
        string resolved = string.IsNullOrEmpty(normalizedPref)
            ? ResolveSystemLanguage()
            : normalizedPref;

        bool changed = _preferenceCode != normalizedPref || _currentLanguage != resolved;
        _preferenceCode = normalizedPref;
        _currentLanguage = resolved;

        if (string.IsNullOrEmpty(normalizedPref))
        {
            Preferences.Default.Remove(LanguageKey);
        }
        else
        {
            Preferences.Default.Set(LanguageKey, normalizedPref);
        }

        if (changed)
        {
            LanguageChanged?.Invoke();
        }
    }

    public static string ResolveSystemLanguage()
    {
        string twoLetter = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.ToLowerInvariant();
        if (twoLetter is "iv" or "")
        {
            twoLetter = CultureInfo.CurrentCulture.TwoLetterISOLanguageName.ToLowerInvariant();
        }

        return twoLetter switch
        {
            "sv" => "sv",
            "nl" => "nl",
            "de" => "de",
            "fr" => "fr",
            "es" => "es",
            "it" => "it",
            "pt" => "pt",
            "pl" => "pl",
            "no" or "nb" or "nn" => "no",
            "da" => "da",
            _ => "en"
        };
    }

    private static string NormalizeSavedPreference(string code)
    {
        string normalized = (code ?? string.Empty).Trim().ToLowerInvariant();
        if (normalized is "nb" or "nn") normalized = "no";
        return normalized is "sv" or "en" or "nl" or "de" or "fr" or "es" or "it" or "pt" or "pl" or "no" or "da"
            ? normalized
            : string.Empty;
    }

    private static Dictionary<string, Dictionary<string, string>> LoadExtraDictionaries()
    {
        try
        {
            var assembly = typeof(LocalizationService).Assembly;
            string? resName = assembly.GetManifestResourceNames()
                .FirstOrDefault(n => n.EndsWith("translations.json", StringComparison.OrdinalIgnoreCase));
            if (resName is null) return new();

            using Stream? stream = assembly.GetManifestResourceStream(resName);
            if (stream is null) return new();

            return JsonSerializer.Deserialize(stream, LocalizationJsonContext.Default.DictionaryStringDictionaryStringString) ?? new();
        }
        catch
        {
            return new();
        }
    }

    public string T(string key)
    {
        if (_currentLanguage == "sv" && Swedish.TryGetValue(key, out string? svVal)) return svVal;
        if (_currentLanguage == "en" && English.TryGetValue(key, out string? enVal)) return enVal;
        if (ExtraDictionaries.TryGetValue(_currentLanguage, out var extra) && extra.TryGetValue(key, out string? exVal))
        {
            return exVal;
        }
        if (English.TryGetValue(key, out string? fallbackEn)) return fallbackEn;
        if (Swedish.TryGetValue(key, out string? fallbackSv)) return fallbackSv;
        return key;
    }

    public string Format(string key, params object[] args) => string.Format(T(key), args);

    private static readonly Dictionary<string, string> Swedish = new()
    {
        // Common
        ["Ok"] = "OK",
        ["Cancel"] = "Avbryt",
        ["Save"] = "Spara",
        ["Delete"] = "Ta bort",
        ["Copy"] = "Kopiera",
        ["Show"] = "Visa",
        ["Hide"] = "Dölj",
        ["Back"] = "Tillbaka",
        ["Error"] = "Fel",

        // UnlockPage
        ["UnlockHeroTag"] = "Krypterat lokalt • Helt utan molnspårning",
        ["UnlockEyebrow"] = "LÅS UPP DITT VALV",
        ["UnlockWelcome"] = "Välkommen tillbaka",
        ["MasterPasswordPlaceholder"] = "Huvudlösenord",
        ["UnlockBtn"] = "Lås upp Vaultiq",
        ["UnlockBiometricPrefix"] = "Lås upp med ",
        ["RestoreBakBtn"] = "Återställ från automatisk säkerhetskopia (.bak)",
        ["Step2Badge"] = "STEG 2 AV 2 • GOOGLE AUTHENTICATOR",
        ["Step2Title"] = "Bekräfta med engångskod",
        ["Step2Hint"] = "Öppna Google Authenticator och skriv in den 6-siffriga koden (eller en återställningskod).",
        ["Step2Placeholder"] = "123456 eller ABCD-EFGH",
        ["VerifyOpenBtn"] = "Verifiera och öppna valvet",
        ["NewVaultEyebrow"] = "NYTT VALV",
        ["NewVaultTitle"] = "Kom igång på 30 sekunder",
        ["NewVaultHint"] = "Välj ett starkt huvudlösenord (sparas aldrig i klartext):",
        ["Min8Placeholder"] = "Minst 8 tecken",
        ["ConfirmPasswordPlaceholder"] = "Bekräfta huvudlösenord",
        ["EnableBioPrefix"] = "Aktivera snabb upplåsning med ",
        ["CreateVaultBtn"] = "Skapa mitt valv",
        ["HaveVaultElsewhere"] = "Har du redan Vaultiq på mobilen eller datorn?",
        ["ForgotUseColdKeyHint"] = "Glömt huvudlösenord? Återställ valvet med USB + papperskod:",
        ["FetchWifiBtn"] = "Återställ backup (.vaultiq)",
        ["ColdKeyUnlockBtn"] = "Cold Key (USB)",
        ["ColdKeyPanelBadge"] = "VAULTIQ COLD KEY • USB + PAPPERSKOD",
        ["ColdKeyPanelTitle"] = "Återställ hela kontot från USB",
        ["ColdKeyPanelHint"] = "Välj återställningsfilen (.vaultiq-cold) på ditt USB-minne, ange din papperskod och välj ett nytt huvudlösenord.",
        ["ColdKeyPickFileBtn"] = "Välj Cold Key-fil (.vaultiq-cold)",
        ["ColdKeyPickFileMobileBtn"] = "Välj .vaultiq-cold (USB / Filer)",
        ["ColdKeyDetectUsbBtn"] = "Hitta USB",
        ["ColdKeyNoFilePicked"] = "Ingen .vaultiq-cold-fil vald ännu.",
        ["ColdKeyPaperPlaceholder"] = "Papperskod (XXXX-XXXX-...)",
        ["ColdKeyRestoreConfirmBtn"] = "Återställ & Öppna valvet",
        ["ColdKeyRestoring"] = "Återställer valv från Cold Key...",
        ["StrengthPrefix"] = "Lösenordsstyrka: ",
        ["ErrEnterMaster"] = "Ange ditt huvudlösenord.",
        ["ErrUnlocking"] = "Låser upp valvet...",
        ["ErrWrongPassword"] = "Fel huvudlösenord. Försök igen.",
        ["ErrCooldown"] = "Vänta {0} sekunder innan nästa försök.",
        ["ErrCorrupt"] = "Valvfilen verkar skadad.",
        ["ErrMin8"] = "Välj ett huvudlösenord på minst 8 tecken.",
        ["ErrMismatch"] = "Lösenorden matchar inte.",
        ["ErrCreating"] = "Skapar ditt krypterade valv...",
        ["ErrEnterTotp"] = "Ange koden från Google Authenticator.",
        ["ErrWrongTotp"] = "Fel kod. Kontrollera koden i Google Authenticator och försök igen.",
        ["WaitingFor"] = "Väntar på {0}...",
        ["RestoreBakTitle"] = "Återställ från säkerhetskopia?",
        ["RestoreBakMsg"] = "Vill du ersätta den skadade valvfilen med den senaste automatiska säkerhetskopian (.bak)?",
        ["RestoreBtn"] = "Återställ",
        ["RestoredBakStatus"] = "Säkerhetskopian återställdes. Ange ditt huvudlösenord.",

        // VaultListPage
        ["SearchPlaceholder"] = "Sök konto, användarnamn, kategori...",
        ["AllFilter"] = "Alla",
        ["FavoritesFilter"] = "★ Favoriter",
        ["LoginsFilter"] = "Inloggningar",
        ["CardsFilter"] = "Betalkort",
        ["NotesFilter"] = "Anteckningar",
        ["CountOne"] = "1 sparat objekt",
        ["CountMany"] = "{0} sparade objekt",
        ["EmptyTitle"] = "Ditt Vaultiq-valv är redo",
        ["EmptySubtitle"] = "Lägg till ditt första konto, betalkort eller anteckning — eller återställ från krypterad backup i Inställningar.",
        ["EmptyNoMatchTitle"] = "Inga träffar",
        ["EmptyNoMatchSubtitle"] = "Prova ett annat sökord eller välj 'Alla' i filtret ovan.",
        ["AddFirstBtn"] = "+ Lägg till första posten",
        ["SyncWifiBtn"] = "Importera backup / CSV",
        ["UserBtn"] = "Användare",
        ["PassBtn"] = "Lösenord",
        ["CardNumBtn"] = "Kortnr",
        ["CardCvvBtn"] = "CVV",
        ["CopyNoteBtn"] = "Kopiera",
        ["Copy2FaBtn"] = "Kopiera 2FA",
        ["NewAccountBtn"] = "+ Ny post",
        ["Generator"] = "Generator",
        ["WifiSync"] = "Wi-Fi Synk",
        ["SecurityAudit"] = "Säkerhetskoll",
        ["Trash"] = "Papperskorg",
        ["Settings"] = "Inställningar",
        ["Lock"] = "Lås",
        ["CopiedUser"] = "Användarnamn kopierat.",
        ["CopiedPass"] = "Lösenord kopierat (rensas om 30s).",
        ["CopiedCardNum"] = "Kortnummer kopierat (rensas om 30s).",
        ["CopiedCardCvv"] = "CVV kopierat (rensas om 30s).",
        ["CopiedNote"] = "Anteckning kopierad (rensas om 30s).",
        ["Copied2Fa"] = "2FA-kod {0} kopierad.",
        ["NoUserCopy"] = "Inget användarnamn att kopiera.",
        ["NoPassCopy"] = "Inget lösenord att kopiera.",
        ["NoCardNumCopy"] = "Inget kortnummer att kopiera.",
        ["NoCardCvvCopy"] = "Ingen CVV att kopiera.",
        ["NoNoteCopy"] = "Ingen anteckning att kopiera.",
        ["SecureNoteBadge"] = "Säker anteckning",

        // EntryDetailPage
        ["EntryDetailsTitle"] = "Postdetaljer",
        ["NewEntryTitle"] = "Ny post",
        ["EntryTypeLabel"] = "Typ av post",
        ["TypeLoginBtn"] = "Inloggning",
        ["TypeCardBtn"] = "Betalkort",
        ["TypeNoteBtn"] = "Anteckning",
        ["CardHolderLabel"] = "Kortinnehavare",
        ["CardHolderPlaceholder"] = "Förnamn Efternamn",
        ["CardNumberLabel"] = "Kortnummer",
        ["CardNumberPlaceholder"] = "1234 5678 9012 3456",
        ["CardExpiryLabel"] = "Utgångsdatum",
        ["CardExpiryPlaceholder"] = "MM/ÅÅ",
        ["CardCvvLabel"] = "CVV / CVC",
        ["CardCvvPlaceholder"] = "123",
        ["CardPinLabel"] = "PIN-kod (valfri)",
        ["CardPinPlaceholder"] = "1234",
        ["NotesCopyBtn"] = "Kopiera anteckning",
        ["RestoreHistoryBtn"] = "Återställ",
        ["RestoredHistoryStatus"] = "Tidigare lösenord infogat. Tryck på Spara för att verkställa.",
        ["TitleLabel"] = "Titel *",
        ["TitlePlaceholder"] = "T.ex. GitHub, ICA-kort, Recovery-koder",
        ["FavoriteLabel"] = "Favorit ★",
        ["UsernameLabel"] = "Användarnamn / E-post",
        ["PasswordLabel"] = "Lösenord",
        ["CreateBtn"] = "Skapa",
        ["UrlLabel"] = "Webbadress",
        ["OpenUrlBtn"] = "Öppna",
        ["CategoryLabel"] = "Kategori",
        ["CategoryPlaceholder"] = "T.ex. Privat, Arbete, Bank & ID",
        ["TagsLabel"] = "Taggar (kommaseparerade)",
        ["TagsPlaceholder"] = "t.ex. jobb, moln, viktig",
        ["NotesLabel"] = "Anteckningar",
        ["NotesPlaceholder"] = "Valfria anteckningar...",
        ["TotpCardTitle"] = "2FA / Google Authenticator (TOTP)",
        ["TotpCardHint"] = "Klistra in din Base32-nyckel (t.ex. JBSWY3DPEHPK3PXP) eller en hel otpauth://totp/...-länk.",
        ["TotpPlaceholder"] = "Hemlig nyckel eller otpauth://totp/...",
        ["Copy2FaCodeBtn"] = "Kopiera 2FA-kod",
        ["CopyOtpUriBtn"] = "Kopiera otpauth://",
        ["HistoryTitle"] = "Tidigare lösenord",
        ["HistoryHint"] = "Tidigare lösenord sparas automatiskt när du ändrar lösenord på detta konto.",
        ["SaveEntryBtn"] = "Spara konto",
        ["DeleteEntryBtn"] = "Flytta till papperskorg",
        ["CreatedPrefix"] = "Skapad: ",
        ["UpdatedPrefix"] = "Senast ändrad: ",
        ["DeleteConfirmTitle"] = "Flytta till papperskorg?",
        ["DeleteConfirmMsg"] = "Kontot flyttas till papperskorgen och kan återställas senare.",
        ["MoveToTrash"] = "Flytta",

        // TrashPage
        ["TrashTitle"] = "Papperskorg",
        ["TrashHint"] = "Raderade konton ligger kvar här så du alltid kan ångra dig. Återställ eller ta bort permanent.",
        ["TrashEmptyTitle"] = "Papperskorgen är tom",
        ["TrashEmptySubtitle"] = "Konton du tar bort hamnar här först så du alltid kan ångra dig.",
        ["EmptyTrashBtn"] = "Töm papperskorg",
        ["DeleteForeverBtn"] = "Radera permanent",
        ["DeletedAtPrefix"] = "Borttagen: ",
        ["EmptyTrashConfirmTitle"] = "Tömma papperskorgen?",
        ["EmptyTrashConfirmMsg"] = "Kontona tas bort permanent från den här enheten. (Om en annan enhet inte hunnit synka kan de återuppstå därifrån.)",

        // SecurityAuditPage
        ["AuditTitle"] = "Säkerhetskoll",
        ["AuditHint"] = "Lokal analys i minnet (ingen data lämnar din enhet).",
        ["AuditReused"] = "Återanvända",
        ["AuditWeak"] = "Svaga",
        ["AuditNo2Fa"] = "Utan 2FA",
        ["AuditCleanTitle"] = "Allt ser starkt ut!",
        ["AuditCleanSubtitle"] = "Inga svaga eller återanvända lösenord hittades i ditt valv.",
        ["AuditFix"] = "Åtgärda →",
        ["AuditReusedReason"] = "Återanvänt lösenord (delas av {0} konton)",
        ["AuditWeakReason"] = "Svagt lösenord – byt gärna till ett slumpmässigt i generatorn",
        ["BreachCardTitle"] = "Anonym dataläckekontroll (k-Anonymity)",
        ["BreachCardHint"] = "Valfri kontroll: skickar endast 5 tecken av en SHA-1-hash med padding. Dina lösenord lämnar aldrig enheten.",
        ["BreachCheckBtn"] = "Kontrollera mot kända dataläckor",
        ["BreachChecking"] = "Kontrollerar anonymt...",
        ["BreachCleanMsg"] = "Inga läckta lösenord hittades bland {0} kontrollerade konton!",
        ["BreachFoundMsg"] = "Varning: {0} konto(n) hittades i kända dataläckor – byt lösenord på dessa!",
        ["BreachFindingReason"] = "Hittades i kända dataläckor ({0:N0} träffar) – byt direkt!",

        // SettingsPage
        ["SettingsTitle"] = "Inställningar",
        ["LanguageSection"] = "Språk / Language",
        ["LanguageHint"] = "Välj språk för gränssnittet.",
        ["ThemeSection"] = "Tema / Utseende",
        ["ThemeHint"] = "Välj mellan mörkt läge, ljust läge eller följ systemet.",
        ["ThemeOptDark"] = "Mörkt läge (Dark)",
        ["ThemeOptLight"] = "Ljust läge (Light)",
        ["ThemeOptSystem"] = "Följ systemet (Auto)",
        ["ThemeUpdatedMsg"] = "Tema uppdaterat till: {0}.",
        ["AutoLockSection"] = "Autolås",
        ["AutoLockHint"] = "Låser valvet automatiskt och rensar nyckeln ur minnet efter inaktivitet.",
        ["AutoLockAfter"] = "Lås efter inaktivitet",
        ["LockOnBg"] = "Lås direkt i bakgrunden / minimerad",
        ["ScreenCaptureSection"] = "Skärmdumps- & inspelningsskydd",
        ["ScreenCaptureHint"] = "Blockerar skärmdumpar, skärminspelning och förhandsgranskning i appväxlaren när valvet är öppet.",
        ["ScreenCaptureToggle"] = "Blockera skärmdumpar och skärminspelning",
        ["ScreenCaptureEnabledMsg"] = "Skärmdumps- och inspelningsskydd aktiverat.",
        ["ScreenCaptureDisabledMsg"] = "Skärmdumps- och inspelningsskydd inaktiverat.",
        ["QuickSearchActive"] = "Snabbsök aktiverat (Ctrl+Shift+V)",
        ["TrayOpen"] = "Öppna Vaultiq",
        ["TrayQuickSearch"] = "Snabbsök (Ctrl+Shift+V)",
        ["TrayLock"] = "Lås valvet",
        ["TrayExit"] = "Avsluta Vaultiq",
        ["TraySection"] = "Systemfält & Snabbsök (Windows)",
        ["TrayHint"] = "Håll Vaultiq redo nere vid klockan och öppna snabbsökning när som helst med Ctrl + Shift + V.",
        ["TrayCloseToggle"] = "Dölj till systemfältet när fönstret stängs",
        ["HideToTrayBtn"] = "Dölj till systemfältet nu",
        ["BrowserBridgeSection"] = "Webbläsartillägg (Chrome & Edge)",
        ["BrowserBridgeHint"] = "Anslut Chrome/Edge-tillägget lokalt via krypterad Native Messaging-brygga (endast när valvet är upplåst).",
        ["BrowserBridgeToggle"] = "Tillåt lokal webbläsarbrygga",
        ["ExtensionIdPlaceholder"] = "Klistra in Extension ID (32 tecken från tillägget)",
        ["RegisterBridgeBtn"] = "Aktivera brygga för Chrome & Edge",
        ["BridgeActivatedBtn"] = "Aktiverad ✓ (Uppdatera ID)",
        ["BridgeActivatedStatus"] = "Aktiverad ✓ — Chrome & Edge kan ansluta när valvet är upplåst.",
        ["BridgeRegisteredOk"] = "Brygga aktiverad för Chrome & Edge! Klicka på 'Anslut till Vaultiq' i tillägget.",
        ["ColdKeyBadge"] = "2-AV-2 KALL ÅTERSTÄLLNING",
        ["ColdKeySection"] = "Vaultiq Cold Key",
        ["ColdKeyHint"] = "Skapa en kall USB-återställningsnyckel parad med en unik papperskod. Båda delarna krävs för att återskapa hela valvet.",
        ["ColdKeyRefreshUsbBtn"] = "Sök USB",
        ["ColdKeyChooseLocationOpt"] = "Välj mapp / Spara som...",
        ["ColdKeyAndroidUsbHint"] = "Anslut ett USB-C-minne (OTG) eller välj valfri mapp när du trycker på knappen nedan.",
        ["ColdKeyAdvancedShow"] = "Återanvänd befintlig papperskod ▾",
        ["ColdKeyAdvancedHide"] = "Dölj befintlig papperskod ▴",
        ["ColdKeyPaperOptPlaceholder"] = "Befintlig papperskod (tom = ny slumpad kod)",
        ["ColdKeyWriteBtn"] = "Skapa Cold Key (.vaultiq-cold)",
        ["ColdKeyWriteAndroidBtn"] = "Spara Cold Key till USB-C / Filer",
        ["ColdKeyPaperWarning"] = "VIKTIGT: Skriv ner denna papperskod för hand och förvara den separat från USB-minnet (sparas aldrig på USB):",
        ["ColdKeyCopyPaperBtn"] = "Kopiera kod (60s)",
        ["ColdKeyHidePaperBtn"] = "Dölj",
        ["ColdKeySavedStatus"] = "Cold Key sparad! Skriv ner papperskoden säkert — förvara den separat från USB-minnet.",
        ["ColdKeyCancelled"] = "Sparandet avbröts — ingen Cold Key-fil skrevs.",
        ["ColdKeyNoUsbPicked"] = "Inget USB-minne hittat — anslut ett USB-minne eller välj 'Välj mapp / Spara som...'.",
        ["AndroidAutofillSection"] = "Android Autofyll",
        ["AndroidAutofillHint"] = "Låt Vaultiq fylla i användarnamn och lösenord i Chrome och andra appar.",
        ["EnableAutofillBtn"] = "Öppna Android Autofyll-inställningar",
        ["AutofillEnabledText"] = "Vaultiq är aktiverat som Autofyll-tjänst på enheten.",
        ["GoogleAuthSection"] = "Google Authenticator vid inloggning",
        ["ChangeMasterSection"] = "Byt huvudlösenord",
        ["ChangeMasterHint"] = "Omkrypterar databasnyckeln (DEK) med nytt salt och ny Argon2id-nyckel.",
        ["UpdateMasterBtn"] = "Uppdatera huvudlösenord",
        ["ImportBackupSection"] = "Import & krypterad säkerhetskopia",
        ["ImportBackupHint"] = "Importera lösenord från webbläsare eller exportera/återställ en helt AES-256-GCM-krypterad kopia.",
        ["OpenAuditBtn"] = "Säkerhetskoll (svaga & återanvända)",
        ["OpenTrashBtn"] = "Öppna papperskorgen",
        ["ImportCsvBtn"] = "Importera CSV (Chrome / Edge / Bitwarden)",
        ["ExportBackupBtn"] = "Skapa krypterad backup nu (.vaultiq)",
        ["ImportBackupBtn"] = "Återställ från krypterad backup (.vaultiq / .pvalv)",
        ["LastBackupNever"] = "Senaste manuella backup: Ingen skapad ännu",
        ["LastBackupAt"] = "Senaste manuella backup: {0}",
        ["DbInfoSection"] = "Säkerhetskopia & databasfil",
        ["OpenExplorerBtn"] = "Visa databasfil i Utforskaren",
        ["LockNowBtn"] = "Lås valvet nu",

        // WifiSyncPage
        ["WifiSyncTitle"] = "Lokalt Wi-Fi Synk",
        ["WifiGuideTitle"] = "Så här synkar du utan moln:",
        ["WifiGuide1"] = "• Se till att datorn och mobilen är på samma Wi-Fi.",
        ["WifiGuide2"] = "• Tryck 'Starta synk-värd' på enheten du vill synka med.",
        ["WifiGuide3"] = "• På andra enheten: tryck 'Sök enheter' och skriv in den 6-siffriga koden.",
        ["WifiHostHeader"] = "1. Kör denna enhet som synk-värd",
        ["StartHostBtn"] = "Starta synk-värd",
        ["StopHostBtn"] = "Stoppa synk-värd",
        ["HostPinLabel"] = "Engångs-PIN för parning:",
        ["WifiClientHeader"] = "2. Anslut till en annan enhet",
        ["DiscoverBtn"] = "Sök enheter på lokalt Wi-Fi",
        ["SyncNowBtn"] = "Synka tvåvägs nu",
        ["FetchInitialBtn"] = "Hämta krypterat valv första gången",

        // PasswordGeneratorPage
        ["GeneratorTitle"] = "Lösenordsgenerator",
        ["RegenerateBtn"] = "Slumpa nytt",
        ["UsePasswordBtn"] = "Använd detta lösenord i posten",
        ["PasswordTab"] = "Lösenord",
        ["PassphraseTab"] = "Lösenfras",
        ["LengthLabel"] = "Längd",
        ["UpperLabel"] = "Versaler (A-Z)",
        ["LowerLabel"] = "Gemener (a-z)",
        ["DigitsLabel"] = "Siffror (0-9)",
        ["SymbolsLabel"] = "Symboler (!@#$...)",
        ["AmbiguousLabel"] = "Undvik förväxlingsbara (0, O, 1, l, I)",
        ["WordCountLabel"] = "Antal ord",
        ["CapitalizeLabel"] = "Stor begynnelsebokstav",
        ["AppendDigitLabel"] = "Lägg till siffra",

        // SupportPage
        ["Support"] = "Stöd & Idéer",
        ["SupportTitle"] = "Stöd & Funktionsönskemål",
        ["SupportHeroTitle"] = "Stöd utvecklingen av Vaultiq",
        ["SupportHeroBody"] = "Vaultiq är 100 % lokalt, reklamfritt och spårar ingenting. Alla säkerhetsfunktioner är alltid gratis. Om appen hjälper dig i vardagen får du gärna skänka ett valfritt bidrag för underhåll och nya uppdateringar!",
        ["SupportVoluntaryBadge"] = "100 % frivilligt • Alla funktioner ingår alltid",
        ["SupportWebsiteTitle"] = "Donationssida online",
        ["SupportWebsiteHint"] = "Öppna Vaultiqs webbsida för att välja belopp och betalningssätt tryggt i din webbläsare.",
        ["SupportOpenWebBtn"] = "Öppna donationssidan",
        ["SupportOtherMethods"] = "Andra sätt att stötta",
        ["SupportSetupNeededTitle"] = "Ej konfigurerad ännu",
        ["SupportSetupNeededMsg"] = "Byt ut platshållarlänken/e-posten i SupportConfig.cs innan du släpper appen.",
        ["FeatureCardTitle"] = "Önska en funktion eller ge feedback",
        ["FeatureCardHint"] = "Har du en idé som skulle göra Vaultiq ännu bättre? Skriv här – ingen valvdata bifogas någonsin.",
        ["FeatureTitlePlaceholder"] = "Kort titel (t.ex. Stöd för hårdvarunyckel)",
        ["FeatureBodyPlaceholder"] = "Beskriv funktionen eller problemet...",
        ["FeatureIncludeDevice"] = "Inkludera plattform & appversion (aldrig lösenord)",
        ["FeatureSendEmailBtn"] = "Skicka via e-post",
        ["FeatureSendGitHubBtn"] = "Skapa på GitHub",
        ["FeatureMissingText"] = "Skriv minst en kort titel på din idé.",
        ["FeatureCopiedFallback"] = "Texten kopierades till urklipp.",

        // Navigation & Shell Sidebar
        ["NavEntries"] = "Alla poster",
        ["NavGenerator"] = "Lösenordsgenerator",
        ["NavAudit"] = "Säkerhetskoll",
        ["NavSync"] = "Lokal Wi-Fi-synk",
        ["NavTrash"] = "Papperskorg",
        ["NavSupport"] = "Support & Feedback",
        ["NavSettings"] = "Inställningar",
        ["NavLockVault"] = "Lås valv",
        ["ZkBadgeTitle"] = "ZERO-KNOWLEDGE ACTIVE",
        ["ZkBadgeSub"] = "Argon2id + AES-256-GCM",
        ["AllItemsHeader"] = "Alla poster ({0})",
        ["AddNewEntryDesktopBtn"] = "+ Ny post",
        ["AddNewEntryMobileBtn"] = "+ Lägg till ny post",
        ["PasswordLabelColon"] = "Lösenord:",
        ["OverallScoreTitle"] = "Övergripande valvpoäng",
        ["WeakPasswordsTitle"] = "Svaga lösenord",
        ["ReusedPasswordsTitle"] = "Återanvända lösenord",
        ["FoundZeroFormat"] = "{0} st",
        ["GeneratorCardTitle"] = "Kryptografisk lösenords- & frasgenerator",
        ["WifiDesktopHeader"] = "Lokal Wi-Fi-synk — Dator ↔ Mobil",
        ["WifiArchTitle"] = "Zero-Cloud Säkerhetsarkitektur",
        ["WifiArch1"] = "✓ End-to-end AES-256-GCM-kryptering över nätverk",
        ["WifiArch2"] = "✓ Huvudlösenord skickas aldrig över nätverket",
        ["WifiArch3"] = "✓ Tvåvägs konfliktfri synk av poster & papperskorg",
        ["WifiArch4"] = "✓ Fungerar helt offline på valfritt hemma-Wi-Fi",
        ["WifiArch5"] = "✓ Stöd för Android-fingeravtryck & Autofyll",
        ["WifiArch6"] = "✓ Atomisk .tmp/.bak-lagring skyddar mot korruption",
        ["AuditDesktopHeader"] = "Valvhälsa & Säkerhetskoll",
        ["No2FaSummaryFormat"] = "✓ Lokal minnesanalys aktiv  •  {0} inloggning(ar) utan 2FA",
        ["GenStrengthFormat"] = "Längd: {0} tecken  •  Entropi: {1} bitar (CSPRNG)  •  {2}",
        ["HostPinCaption"] = "PARNINGSKOD:",
        ["StopHostListeningBtn"] = "Lyssnar på lokalt Wi-Fi (Stoppa)",
        ["AccountsCountFormat"] = "Aktiva konton: {0}  |  Papperskorg: {1}",
        ["VaultFileFormat"] = "Valvfil: {0}",

        // Platform Biometrics
        ["ProviderFingerprint"] = "Fingeravtryck",
        ["ProviderWindowsHello"] = "Windows Hello"
    };

    private static readonly Dictionary<string, string> English = new()
    {
        ["Ok"] = "OK",
        ["Cancel"] = "Cancel",
        ["Save"] = "Save",
        ["Delete"] = "Delete",
        ["Copy"] = "Copy",
        ["Show"] = "Show",
        ["Hide"] = "Hide",
        ["Back"] = "Back",
        ["Error"] = "Error",

        ["UnlockHeroTag"] = "Encrypted locally • Zero cloud tracking",
        ["UnlockEyebrow"] = "UNLOCK YOUR VAULT",
        ["UnlockWelcome"] = "Welcome back",
        ["MasterPasswordPlaceholder"] = "Master password",
        ["UnlockBtn"] = "Unlock Vaultiq",
        ["UnlockBiometricPrefix"] = "Unlock with ",
        ["RestoreBakBtn"] = "Restore from automatic backup (.bak)",
        ["Step2Badge"] = "STEP 2 OF 2 • GOOGLE AUTHENTICATOR",
        ["Step2Title"] = "Confirm with 2FA code",
        ["Step2Hint"] = "Open Google Authenticator and enter the 6-digit code (or a recovery code).",
        ["Step2Placeholder"] = "123456 or ABCD-EFGH",
        ["VerifyOpenBtn"] = "Verify and open vault",
        ["NewVaultEyebrow"] = "NEW VAULT",
        ["NewVaultTitle"] = "Get started in 30 seconds",
        ["NewVaultHint"] = "Choose a strong master password (never stored in plaintext):",
        ["Min8Placeholder"] = "At least 8 characters",
        ["ConfirmPasswordPlaceholder"] = "Confirm master password",
        ["EnableBioPrefix"] = "Enable quick unlock with ",
        ["CreateVaultBtn"] = "Create my vault",
        ["HaveVaultElsewhere"] = "Already using Vaultiq on another device?",
        ["ForgotUseColdKeyHint"] = "Forgot master password? Recover vault with USB + Paper Code:",
        ["FetchWifiBtn"] = "Restore backup (.vaultiq)",
        ["ColdKeyUnlockBtn"] = "Cold Key (USB)",
        ["ColdKeyPanelBadge"] = "VAULTIQ COLD KEY • USB + PAPER CODE",
        ["ColdKeyPanelTitle"] = "Restore full vault from USB",
        ["ColdKeyPanelHint"] = "Select your .vaultiq-cold recovery file from USB, enter your Paper Code, and set a new master password.",
        ["ColdKeyPickFileBtn"] = "Pick Cold Key file (.vaultiq-cold)",
        ["ColdKeyPickFileMobileBtn"] = "Choose .vaultiq-cold (USB / Files)",
        ["ColdKeyDetectUsbBtn"] = "Find USB",
        ["ColdKeyNoFilePicked"] = "No .vaultiq-cold file selected yet.",
        ["ColdKeyPaperPlaceholder"] = "Paper code (XXXX-XXXX-...)",
        ["ColdKeyRestoreConfirmBtn"] = "Restore & Open vault",
        ["ColdKeyRestoring"] = "Restoring vault from Cold Key...",
        ["StrengthPrefix"] = "Password strength: ",
        ["ErrEnterMaster"] = "Enter your master password.",
        ["ErrUnlocking"] = "Unlocking vault...",
        ["ErrWrongPassword"] = "Wrong master password. Try again.",
        ["ErrCooldown"] = "Please wait {0} seconds before trying again.",
        ["ErrCorrupt"] = "The vault file appears corrupted.",
        ["ErrMin8"] = "Choose a master password of at least 8 characters.",
        ["ErrMismatch"] = "Passwords do not match.",
        ["ErrCreating"] = "Creating your encrypted vault...",
        ["ErrEnterTotp"] = "Enter the code from Google Authenticator.",
        ["ErrWrongTotp"] = "Invalid code. Check Google Authenticator and try again.",
        ["WaitingFor"] = "Waiting for {0}...",
        ["RestoreBakTitle"] = "Restore from backup?",
        ["RestoreBakMsg"] = "Replace the damaged vault file with the latest automatic backup (.bak)?",
        ["RestoreBtn"] = "Restore",
        ["RestoredBakStatus"] = "Backup restored. Enter your master password.",

        ["SearchPlaceholder"] = "Search accounts, usernames, categories...",
        ["AllFilter"] = "All",
        ["FavoritesFilter"] = "★ Favorites",
        ["LoginsFilter"] = "Logins",
        ["CardsFilter"] = "Cards",
        ["NotesFilter"] = "Notes",
        ["CountOne"] = "1 saved item",
        ["CountMany"] = "{0} saved items",
        ["EmptyTitle"] = "Your Vaultiq vault is ready",
        ["EmptySubtitle"] = "Add your first login, payment card, or secure note — or restore an encrypted backup in Settings.",
        ["EmptyNoMatchTitle"] = "No matches",
        ["EmptyNoMatchSubtitle"] = "Try another search term or select 'All' above.",
        ["AddFirstBtn"] = "+ Add first item",
        ["SyncWifiBtn"] = "Import backup / CSV",
        ["UserBtn"] = "Username",
        ["PassBtn"] = "Password",
        ["CardNumBtn"] = "Card #",
        ["CardCvvBtn"] = "CVV",
        ["CopyNoteBtn"] = "Copy",
        ["Copy2FaBtn"] = "Copy 2FA",
        ["NewAccountBtn"] = "+ New item",
        ["Generator"] = "Generator",
        ["WifiSync"] = "Wi-Fi Sync",
        ["SecurityAudit"] = "Security Audit",
        ["Trash"] = "Trash",
        ["Settings"] = "Settings",
        ["Lock"] = "Lock",
        ["CopiedUser"] = "Username copied.",
        ["CopiedPass"] = "Password copied (auto-clears in 30s).",
        ["CopiedCardNum"] = "Card number copied (auto-clears in 30s).",
        ["CopiedCardCvv"] = "CVV copied (auto-clears in 30s).",
        ["CopiedNote"] = "Note copied (auto-clears in 30s).",
        ["Copied2Fa"] = "2FA code {0} copied.",
        ["NoUserCopy"] = "No username to copy.",
        ["NoPassCopy"] = "No password to copy.",
        ["NoCardNumCopy"] = "No card number to copy.",
        ["NoCardCvvCopy"] = "No CVV to copy.",
        ["NoNoteCopy"] = "No note to copy.",
        ["SecureNoteBadge"] = "Secure note",

        ["EntryDetailsTitle"] = "Item details",
        ["NewEntryTitle"] = "New item",
        ["EntryTypeLabel"] = "Item type",
        ["TypeLoginBtn"] = "Login",
        ["TypeCardBtn"] = "Card",
        ["TypeNoteBtn"] = "Note",
        ["CardHolderLabel"] = "Cardholder name",
        ["CardHolderPlaceholder"] = "Full name on card",
        ["CardNumberLabel"] = "Card number",
        ["CardNumberPlaceholder"] = "1234 5678 9012 3456",
        ["CardExpiryLabel"] = "Expiry date",
        ["CardExpiryPlaceholder"] = "MM/YY",
        ["CardCvvLabel"] = "CVV / CVC",
        ["CardCvvPlaceholder"] = "123",
        ["CardPinLabel"] = "PIN (optional)",
        ["CardPinPlaceholder"] = "1234",
        ["NotesCopyBtn"] = "Copy note",
        ["RestoreHistoryBtn"] = "Restore",
        ["RestoredHistoryStatus"] = "Previous password filled in. Tap Save to apply.",
        ["TitleLabel"] = "Title *",
        ["TitlePlaceholder"] = "E.g. GitHub, Visa Card, Recovery codes",
        ["FavoriteLabel"] = "Favorite ★",
        ["UsernameLabel"] = "Username / Email",
        ["PasswordLabel"] = "Password",
        ["CreateBtn"] = "Generate",
        ["UrlLabel"] = "Website URL",
        ["OpenUrlBtn"] = "Open",
        ["CategoryLabel"] = "Category",
        ["CategoryPlaceholder"] = "E.g. Personal, Work, Banking",
        ["TagsLabel"] = "Tags (comma-separated)",
        ["TagsPlaceholder"] = "e.g. work, cloud, important",
        ["NotesLabel"] = "Notes",
        ["NotesPlaceholder"] = "Optional notes...",
        ["TotpCardTitle"] = "2FA / Google Authenticator (TOTP)",
        ["TotpCardHint"] = "Paste your Base32 secret (e.g. JBSWY3DPEHPK3PXP) or an otpauth://totp/... URI.",
        ["TotpPlaceholder"] = "Secret key or otpauth://totp/...",
        ["Copy2FaCodeBtn"] = "Copy 2FA code",
        ["CopyOtpUriBtn"] = "Copy otpauth://",
        ["HistoryTitle"] = "Password history",
        ["HistoryHint"] = "Previous passwords are saved automatically whenever you change this account's password.",
        ["SaveEntryBtn"] = "Save account",
        ["DeleteEntryBtn"] = "Move to trash",
        ["CreatedPrefix"] = "Created: ",
        ["UpdatedPrefix"] = "Last updated: ",
        ["DeleteConfirmTitle"] = "Move to trash?",
        ["DeleteConfirmMsg"] = "The account moves to Trash and can be restored later.",
        ["MoveToTrash"] = "Move to Trash",

        ["TrashTitle"] = "Trash",
        ["TrashHint"] = "Deleted accounts stay here so you can always undo. Restore or delete permanently.",
        ["TrashEmptyTitle"] = "Trash is empty",
        ["TrashEmptySubtitle"] = "Accounts you delete appear here first so you can always undo.",
        ["EmptyTrashBtn"] = "Empty trash",
        ["DeleteForeverBtn"] = "Delete permanently",
        ["DeletedAtPrefix"] = "Deleted: ",
        ["EmptyTrashConfirmTitle"] = "Empty trash?",
        ["EmptyTrashConfirmMsg"] = "Accounts will be permanently removed from this device. (An unsynced device may still re-add them.)",

        ["AuditTitle"] = "Security Audit",
        ["AuditHint"] = "100% local in-memory analysis (no data leaves your device).",
        ["AuditReused"] = "Reused",
        ["AuditWeak"] = "Weak",
        ["AuditNo2Fa"] = "No 2FA",
        ["AuditCleanTitle"] = "Everything looks strong!",
        ["AuditCleanSubtitle"] = "No weak or reused passwords were found in your vault.",
        ["AuditFix"] = "Fix →",
        ["AuditReusedReason"] = "Reused password (shared by {0} accounts)",
        ["AuditWeakReason"] = "Weak password – consider generating a stronger one",
        ["BreachCardTitle"] = "Anonymous Data Breach Check (k-Anonymity)",
        ["BreachCardHint"] = "Optional check: sends only a 5-char SHA-1 hash prefix with padding. Your passwords never leave your device.",
        ["BreachCheckBtn"] = "Check against known data breaches",
        ["BreachChecking"] = "Checking anonymously...",
        ["BreachCleanMsg"] = "0 leaked passwords found across {0} checked logins!",
        ["BreachFoundMsg"] = "Alert: {0} login(s) appeared in known data breaches — change those passwords!",
        ["BreachFindingReason"] = "Found in known data breaches ({0:N0} occurrences) — change immediately!",

        ["SettingsTitle"] = "Settings",
        ["LanguageSection"] = "Språk / Language",
        ["LanguageHint"] = "Choose interface language.",
        ["ThemeSection"] = "Appearance / Theme",
        ["ThemeHint"] = "Choose Dark Mode, Light Mode, or follow your system.",
        ["ThemeOptDark"] = "Dark Mode",
        ["ThemeOptLight"] = "Light Mode",
        ["ThemeOptSystem"] = "Follow System (Auto)",
        ["ThemeUpdatedMsg"] = "Theme updated to: {0}.",
        ["AutoLockSection"] = "Auto-lock",
        ["AutoLockHint"] = "Automatically locks the vault and clears keys from memory after inactivity.",
        ["AutoLockAfter"] = "Lock after inactivity",
        ["LockOnBg"] = "Lock immediately when minimized / backgrounded",
        ["ScreenCaptureSection"] = "Screen capture protection",
        ["ScreenCaptureHint"] = "Blocks screenshots, screen recording, and app-switcher previews while the app is open.",
        ["ScreenCaptureToggle"] = "Block screenshots and screen recording",
        ["ScreenCaptureEnabledMsg"] = "Screen capture protection enabled.",
        ["ScreenCaptureDisabledMsg"] = "Screen capture protection disabled.",
        ["QuickSearchActive"] = "Quick search active (Ctrl+Shift+V)",
        ["TrayOpen"] = "Open Vaultiq",
        ["TrayQuickSearch"] = "Quick Search (Ctrl+Shift+V)",
        ["TrayLock"] = "Lock Vault",
        ["TrayExit"] = "Exit Vaultiq",
        ["TraySection"] = "System Tray & Quick Search (Windows)",
        ["TrayHint"] = "Keep Vaultiq ready in the notification area and open quick search anytime with Ctrl + Shift + V.",
        ["TrayCloseToggle"] = "Minimize to system tray when closing window",
        ["HideToTrayBtn"] = "Minimize to tray now",
        ["BrowserBridgeSection"] = "Browser Extension (Chrome & Edge)",
        ["BrowserBridgeHint"] = "Connect the Chrome/Edge extension locally via an authenticated Native Messaging bridge (only when unlocked).",
        ["BrowserBridgeToggle"] = "Allow local browser extension bridge",
        ["ExtensionIdPlaceholder"] = "Paste Extension ID (32 chars from extension popup)",
        ["RegisterBridgeBtn"] = "Enable bridge for Chrome & Edge",
        ["BridgeActivatedBtn"] = "Activated ✓ (Update ID)",
        ["BridgeActivatedStatus"] = "Activated ✓ — Chrome & Edge can connect while unlocked.",
        ["BridgeRegisteredOk"] = "Bridge activated for Chrome & Edge! Click 'Connect to Vaultiq' in the extension.",
        ["ColdKeyBadge"] = "2-OF-2 COLD RECOVERY",
        ["ColdKeySection"] = "Vaultiq Cold Key",
        ["ColdKeyHint"] = "Create a cold USB recovery key paired with a unique Paper Code. Both pieces are required to rebuild your vault.",
        ["ColdKeyRefreshUsbBtn"] = "Scan USB",
        ["ColdKeyChooseLocationOpt"] = "Choose folder / Save as...",
        ["ColdKeyAndroidUsbHint"] = "Plug in a USB-C drive (OTG) or choose any folder after tapping the button below.",
        ["ColdKeyAdvancedShow"] = "Reuse existing Paper Code ▾",
        ["ColdKeyAdvancedHide"] = "Hide existing Paper Code ▴",
        ["ColdKeyPaperOptPlaceholder"] = "Existing Paper Code (blank = new random code)",
        ["ColdKeyWriteBtn"] = "Create Cold Key (.vaultiq-cold)",
        ["ColdKeyWriteAndroidBtn"] = "Save Cold Key to USB-C / Files",
        ["ColdKeyPaperWarning"] = "IMPORTANT: Write down this Paper Code by hand and store it separately from the USB drive (never saved on USB):",
        ["ColdKeyCopyPaperBtn"] = "Copy code (60s)",
        ["ColdKeyHidePaperBtn"] = "Hide",
        ["ColdKeySavedStatus"] = "Cold Key saved! Write down the Paper Code safely and store it apart from the USB drive.",
        ["ColdKeyCancelled"] = "Save cancelled — no Cold Key file was written.",
        ["ColdKeyNoUsbPicked"] = "No USB drive found — connect a USB stick or use 'Choose folder / Save as...'.",
        ["AndroidAutofillSection"] = "Android Autofill",
        ["AndroidAutofillHint"] = "Let Vaultiq autofill usernames and passwords in Chrome and other apps.",
        ["EnableAutofillBtn"] = "Open Android Autofill settings",
        ["AutofillEnabledText"] = "Vaultiq is enabled as your Android Autofill service.",
        ["GoogleAuthSection"] = "Google Authenticator for App Login",
        ["ChangeMasterSection"] = "Change master password",
        ["ChangeMasterHint"] = "Re-encrypts the database key (DEK) with a fresh salt and Argon2id key.",
        ["UpdateMasterBtn"] = "Update master password",
        ["ImportBackupSection"] = "Import & Encrypted Backup",
        ["ImportBackupHint"] = "Import passwords from browsers or export/restore an AES-256-GCM encrypted backup.",
        ["OpenAuditBtn"] = "Security Audit (weak & reused)",
        ["OpenTrashBtn"] = "Open Trash",
        ["ImportCsvBtn"] = "Import CSV (Chrome / Edge / Bitwarden)",
        ["ExportBackupBtn"] = "Create encrypted backup now (.vaultiq)",
        ["ImportBackupBtn"] = "Restore from encrypted backup (.vaultiq / .pvalv)",
        ["LastBackupNever"] = "Last manual backup: None created yet",
        ["LastBackupAt"] = "Last manual backup: {0}",
        ["DbInfoSection"] = "Backup & Database File",
        ["OpenExplorerBtn"] = "Show database file in Explorer",
        ["LockNowBtn"] = "Lock vault now",

        ["WifiSyncTitle"] = "Local Wi-Fi Sync",
        ["WifiGuideTitle"] = "How to sync without cloud:",
        ["WifiGuide1"] = "• Ensure your PC and phone are on the same Wi-Fi.",
        ["WifiGuide2"] = "• Tap 'Start sync host' on one device.",
        ["WifiGuide3"] = "• On the other device: tap 'Discover devices' and enter the 6-digit PIN.",
        ["WifiHostHeader"] = "1. Run this device as sync host",
        ["StartHostBtn"] = "Start sync host",
        ["StopHostBtn"] = "Stop sync host",
        ["HostPinLabel"] = "One-time pairing PIN:",
        ["WifiClientHeader"] = "2. Connect to another device",
        ["DiscoverBtn"] = "Discover devices on Wi-Fi",
        ["SyncNowBtn"] = "Sync two-way now",
        ["FetchInitialBtn"] = "Fetch encrypted vault first time",

        ["GeneratorTitle"] = "Password Generator",
        ["RegenerateBtn"] = "Generate new",
        ["UsePasswordBtn"] = "Use this password",
        ["PasswordTab"] = "Password",
        ["PassphraseTab"] = "Passphrase",
        ["LengthLabel"] = "Length",
        ["UpperLabel"] = "Uppercase (A-Z)",
        ["LowerLabel"] = "Lowercase (a-z)",
        ["DigitsLabel"] = "Digits (0-9)",
        ["SymbolsLabel"] = "Symbols (!@#$...)",
        ["AmbiguousLabel"] = "Avoid ambiguous (0, O, 1, l, I)",
        ["WordCountLabel"] = "Words",
        ["CapitalizeLabel"] = "Capitalize words",
        ["AppendDigitLabel"] = "Append digit",

        ["Support"] = "Support & Ideas",
        ["SupportTitle"] = "Support & Feature Requests",
        ["SupportHeroTitle"] = "Support Vaultiq Development",
        ["SupportHeroBody"] = "Vaultiq is 100% local, ad-free, and tracks nothing. Every security feature is free forever. If Vaultiq helps you stay safe, consider leaving a voluntary tip to support maintenance and updates!",
        ["SupportVoluntaryBadge"] = "100% voluntary • All features always included",
        ["SupportWebsiteTitle"] = "Online Donation Page",
        ["SupportWebsiteHint"] = "Open Vaultiq's website in your browser to choose an amount and payment method safely.",
        ["SupportOpenWebBtn"] = "Open donation page",
        ["SupportOtherMethods"] = "Other ways to support",
        ["SupportSetupNeededTitle"] = "Not configured yet",
        ["SupportSetupNeededMsg"] = "Replace the placeholder link/email in SupportConfig.cs before releasing.",
        ["FeatureCardTitle"] = "Request a Feature or Send Feedback",
        ["FeatureCardHint"] = "Have an idea to make Vaultiq better? Write it here — no vault data is ever attached.",
        ["FeatureTitlePlaceholder"] = "Short title (e.g. Hardware key support)",
        ["FeatureBodyPlaceholder"] = "Describe the feature or bug...",
        ["FeatureIncludeDevice"] = "Include OS & app version (never passwords)",
        ["FeatureSendEmailBtn"] = "Send via Email",
        ["FeatureSendGitHubBtn"] = "Open on GitHub",
        ["FeatureMissingText"] = "Please enter at least a short title for your idea.",
        ["FeatureCopiedFallback"] = "Request text copied to clipboard.",

        ["NavEntries"] = "Vault Entries",
        ["NavGenerator"] = "Password Generator",
        ["NavAudit"] = "Security Audit",
        ["NavSync"] = "Local Wi-Fi Sync",
        ["NavTrash"] = "Trash",
        ["NavSupport"] = "Support & Feedback",
        ["NavSettings"] = "Settings",
        ["NavLockVault"] = "Lock Vault",
        ["ZkBadgeTitle"] = "ZERO-KNOWLEDGE ACTIVE",
        ["ZkBadgeSub"] = "Argon2id + AES-256-GCM",
        ["AllItemsHeader"] = "All Vault Items ({0})",
        ["AddNewEntryDesktopBtn"] = "+ New Entry",
        ["AddNewEntryMobileBtn"] = "+ Add New Vault Entry",
        ["PasswordLabelColon"] = "Password:",
        ["OverallScoreTitle"] = "Overall Vault Score",
        ["WeakPasswordsTitle"] = "Weak Passwords",
        ["ReusedPasswordsTitle"] = "Reused Passwords",
        ["FoundZeroFormat"] = "{0} Found",
        ["GeneratorCardTitle"] = "Cryptographic Password & Passphrase Generator",
        ["WifiDesktopHeader"] = "Local Wi-Fi Sync — Windows ↔ Android",
        ["WifiArchTitle"] = "Zero-Cloud Security Architecture",
        ["WifiArch1"] = "✓ End-to-end AES-256-GCM transport encryption",
        ["WifiArch2"] = "✓ Master password never transmitted over the network",
        ["WifiArch3"] = "✓ Two-way conflict-free entry & trash merge",
        ["WifiArch4"] = "✓ Works completely offline on any home router",
        ["WifiArch5"] = "✓ Android Fingerprint & Autofill companion app",
        ["WifiArch6"] = "✓ Atomic .tmp / .bak vault storage prevents corruption",
        ["AuditDesktopHeader"] = "Vault Health & Security Audit",
        ["No2FaSummaryFormat"] = "✓ Local memory analysis active  •  {0} login(s) without 2FA",
        ["GenStrengthFormat"] = "Length: {0} characters  •  Entropy: {1} bits (CSPRNG)  •  {2}",
        ["HostPinCaption"] = "PAIRING CODE:",
        ["StopHostListeningBtn"] = "Listening on Local LAN (Stop)",
        ["AccountsCountFormat"] = "Active accounts: {0}  |  Trash: {1}",
        ["VaultFileFormat"] = "Vault file: {0}",

        ["ProviderFingerprint"] = "Fingerprint",
        ["ProviderWindowsHello"] = "Windows Hello"
    };
}
