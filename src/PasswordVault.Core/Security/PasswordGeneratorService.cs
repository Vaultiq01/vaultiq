using System.Security.Cryptography;

namespace PasswordVault.Core.Security;

public sealed record PasswordGeneratorOptions(
    int Length = 20,
    bool IncludeUppercase = true,
    bool IncludeLowercase = true,
    bool IncludeDigits = true,
    bool IncludeSymbols = true,
    bool ExcludeAmbiguous = false);

public sealed record PassphraseOptions(
    int WordCount = 5,
    string Separator = "-",
    bool CapitalizeWords = true,
    bool AppendDigit = true);

public sealed record PasswordStrengthResult(
    int Score,
    string Label,
    double EntropyBits);

/// <summary>
/// Generates cryptographically random passwords and passphrases using <see cref="RandomNumberGenerator"/>.
/// </summary>
public sealed class PasswordGeneratorService
{
    private const string Uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lowercase = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Symbols = "!@#$%^&*()-_=+[]{};:,.?/";
    private const string AmbiguousChars = "0Oo1lI";

    // Curated offline wordlist of short, distinct, easy-to-type words (256 entries -> 8 bits/word).
    private static readonly string[] Wordlist =
    [
        "albatross", "alpin", "amber", "ankare", "apelsin", "arkiv", "ask", "astrid",
        "atlas", "atom", "avokado", "bambu", "banan", "bark", "basilika", "beck",
        "berg", "birk", "bjork", "blixt", "blomma", "boksida", "bostad", "brasa",
        "bris", "brons", "brygga", "buffel", "citrus", "cykel", "dal", "diamant",
        "dimma", "delfin", "ekorre", "eld", "elva", "falk", "fanal", "fika",
        "fjord", "flagg", "flod", "fokus", "fors", "foton", "frukost", "fyr",
        "galax", "gata", "gazell", "gecko", "glaciar", "glans", "gloria", "gnista",
        "granit", "gravel", "griffin", "grotta", "guldkorn", "hamn", "harmoni", "hav",
        "hjort", "horisont", "humla", "hymn", "igloo", "indigo", "iris", "isberg",
        "jakt", "jasmin", "juniper", "kabel", "kaktus", "kalk", "kamel", "kanel",
        "kanot", "kapell", "karavan", "kartong", "kaskad", "kastanj", "katt", "kavaj",
        "komet", "kompass", "korall", "korg", "krona", "kristall", "kulle", "kultur",
        "kurir", "kvarn", "kvarts", "lagun", "lampa", "larv", "lasso", "lavendel",
        "lejon", "leopard", "lila", "lilja", "linje", "lodjur", "lok", "lotus",
        "lykta", "lyra", "magnet", "makrill", "mango", "mantel", "marmor", "maskot",
        "melodi", "meteor", "mimosa", "mirakel", "moln", "monark", "mossa", "motor",
        "muffins", "muskot", "mynta", "narr", "nektar", "neon", "nord", "novell",
        "nyckel", "nylon", "oas", "ocean", "oktav", "oliv", "opal", "orange",
        "orkide", "ormbunke", "otter", "palats", "palm", "panda", "panter", "papaya",
        "papper", "paraply", "park", "pass", "pasta", "peppar", "pigg", "pil",
        "pilot", "pingvin", "pirat", "planet", "platan", "plommon", "polar", "ponny",
        "portal", "post", "prins", "prisma", "puma", "pussel", "pyramid", "radar",
        "raket", "raps", "regn", "ren", "rev", "riddare", "ring", "robot",
        "rodnad", "ros", "rubin", "ruin", "rymd", "saffran", "safir", "saga",
        "salvia", "sand", "saturn", "savann", "sebra", "segel", "sekel", "sensor",
        "signal", "silver", "siren", "sjostad", "skald", "skatt", "skiffer", "skogen",
        "skugga", "skymning", "slott", "smaragd", "snigel", "snok", "snor", "sol",
        "sommar", "sonat", "spade", "spektrum", "spira", "sport", "sprak", "spruce",
        "staden", "staket", "stam", "stare", "staty", "sten", "stjarna", "storm",
        "strand", "strimma", "studs", "stuga", "svan", "svard", "sval", "symbol",
        "tandem", "tango", "tegel", "tempo", "tenor", "terra", "tiger", "timjan",
        "tindra", "tistel", "topas", "torn", "trast", "trigon", "troll", "trubadur"
    ];

    public string GeneratePassword(PasswordGeneratorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Length < 4 || options.Length > 256)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Password length must be between 4 and 256.");
        }

        List<string> activePools = [];
        if (options.IncludeUppercase) activePools.Add(FilterPool(Uppercase, options.ExcludeAmbiguous));
        if (options.IncludeLowercase) activePools.Add(FilterPool(Lowercase, options.ExcludeAmbiguous));
        if (options.IncludeDigits) activePools.Add(FilterPool(Digits, options.ExcludeAmbiguous));
        if (options.IncludeSymbols) activePools.Add(FilterPool(Symbols, options.ExcludeAmbiguous));

        activePools.RemoveAll(p => p.Length == 0);
        if (activePools.Count == 0)
        {
            throw new ArgumentException("At least one character set must be selected.", nameof(options));
        }

        string combinedPool = string.Concat(activePools);
        char[] chars = new char[options.Length];

        int index = 0;
        // Guarantee at least one character from each enabled pool (when length permits).
        foreach (string pool in activePools)
        {
            if (index >= chars.Length) break;
            chars[index++] = pool[RandomNumberGenerator.GetInt32(pool.Length)];
        }

        while (index < chars.Length)
        {
            chars[index++] = combinedPool[RandomNumberGenerator.GetInt32(combinedPool.Length)];
        }

        // Fisher-Yates shuffle using CSPRNG.
        for (int i = chars.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }

    public string GeneratePassphrase(PassphraseOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.WordCount < 3 || options.WordCount > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "Word count must be between 3 and 16.");
        }

        string[] words = new string[options.WordCount];
        for (int i = 0; i < options.WordCount; i++)
        {
            string w = Wordlist[RandomNumberGenerator.GetInt32(Wordlist.Length)];
            if (options.CapitalizeWords && w.Length > 0)
            {
                w = char.ToUpperInvariant(w[0]) + w[1..];
            }
            words[i] = w;
        }

        if (options.AppendDigit)
        {
            int targetIdx = RandomNumberGenerator.GetInt32(words.Length);
            words[targetIdx] += RandomNumberGenerator.GetInt32(10);
        }

        return string.Join(options.Separator ?? "-", words);
    }

    public PasswordStrengthResult EstimateStrength(string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return new PasswordStrengthResult(0, "Mycket svagt", 0);
        }

        int poolSize = 0;
        if (password.Any(char.IsLower)) poolSize += 26;
        if (password.Any(char.IsUpper)) poolSize += 26;
        if (password.Any(char.IsDigit)) poolSize += 10;
        if (password.Any(c => !char.IsLetterOrDigit(c))) poolSize += 32;

        if (poolSize == 0) poolSize = 26;

        double entropy = password.Length * Math.Log2(poolSize);
        int score = (int)Math.Clamp(Math.Round(entropy / 128.0 * 100.0), 0, 100);

        string label = entropy switch
        {
            < 35 => "Svagt",
            < 60 => "Okej",
            < 85 => "Starkt",
            _ => "Mycket starkt"
        };

        return new PasswordStrengthResult(score, label, Math.Round(entropy, 1));
    }

    private static string FilterPool(string pool, bool excludeAmbiguous)
    {
        if (!excludeAmbiguous) return pool;
        return new string(pool.Where(c => !AmbiguousChars.Contains(c)).ToArray());
    }
}
