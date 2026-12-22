using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PasswordVault.Core.Models;
using PasswordVault.Core.Serialization;

namespace PasswordVault.Core.Crypto;

public sealed record ColdKeyCreationResult(
    byte[] ColdFileBytes,
    string PaperCode);

public sealed record ColdKeyHeader(
    ushort FormatVersion,
    Argon2ParametersConfig KdfConfig,
    byte[] Salt,
    byte[] UsbSecret,
    byte[] PayloadNonce);

/// <summary>
/// 2-of-2 split-key recovery bundle (.vaultiq-cold). Decryption requires both the binary
/// USB secret stored in the AAD-authenticated header and the offline 24-character paper code.
/// </summary>
public sealed class ColdKeyService
{
    public const string ColdFileExtension = ".vaultiq-cold";
    public const string ColdFolderName = "VaultiqColdKey";
    public const string ColdFileName = "Vaultiq-ColdRecovery.vaultiq-cold";
    public const string ColdReadmeFileName = "README_COLD_KEY.txt";

    private const ushort CurrentFormatVersion = 1;
    private const int SaltSizeBytes = VaultCryptoService.SaltSizeBytes;       // 16
    private const int UsbSecretSizeBytes = VaultCryptoService.KeySizeBytes;   // 32
    private const int NonceSizeBytes = VaultCryptoService.NonceSizeBytes;     // 12
    private const int HeaderSizeBytes = 8 + 2 + 12 + SaltSizeBytes + UsbSecretSizeBytes + NonceSizeBytes; // 82

    // Unambiguous 32-character alphabet (no 0/O or 1/I confusion when reading from paper).
    private const string PaperAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const int PaperCodeGroupCount = 6;
    private const int PaperCodeGroupLength = 4; // 6 * 4 = 24 chars = 120 bits of entropy

    private static ReadOnlySpan<byte> MagicBytes => "VLTQCK1\0"u8;

    /// <summary>
    /// Generates a 120-bit CSPRNG paper code formatted as XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
    /// </summary>
    public static string GeneratePaperCode()
    {
        int totalChars = PaperCodeGroupCount * PaperCodeGroupLength;
        Span<char> chars = stackalloc char[totalChars];
        for (int i = 0; i < totalChars; i++)
        {
            chars[i] = PaperAlphabet[RandomNumberGenerator.GetInt32(PaperAlphabet.Length)];
        }

        var sb = new StringBuilder(totalChars + PaperCodeGroupCount - 1);
        for (int g = 0; g < PaperCodeGroupCount; g++)
        {
            if (g > 0) sb.Append('-');
            sb.Append(chars.Slice(g * PaperCodeGroupLength, PaperCodeGroupLength));
        }
        return sb.ToString();
    }

    public static string NormalizePaperCode(string? rawPaperCode)
    {
        if (string.IsNullOrWhiteSpace(rawPaperCode))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(rawPaperCode.Length);
        foreach (char ch in rawPaperCode)
        {
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(char.ToUpperInvariant(ch));
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// Creates a new encrypted Cold Key recovery bundle along with a freshly generated Paper Code.
    /// </summary>
    public ColdKeyCreationResult CreateColdBackup(
        VaultDocument document,
        Argon2ParametersConfig? kdfConfig = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        string paperCode = GeneratePaperCode();
        byte[] fileBytes = CreateColdBackupWithPaperCode(document, paperCode, kdfConfig);
        return new ColdKeyCreationResult(fileBytes, paperCode);
    }

    /// <summary>
    /// Creates or refreshes an encrypted Cold Key recovery bundle bound to a user-supplied Paper Code.
    /// </summary>
    public byte[] CreateColdBackupWithPaperCode(
        VaultDocument document,
        string paperCode,
        Argon2ParametersConfig? kdfConfig = null)
    {
        ArgumentNullException.ThrowIfNull(document);
        string normalizedPaper = NormalizePaperCode(paperCode);
        if (normalizedPaper.Length < 12)
        {
            throw new ArgumentException("Papperskoden är för kort (minst 12 tecken krävs).", nameof(paperCode));
        }

        var config = kdfConfig ?? Argon2ParametersConfig.Default;
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] usbSecret = RandomNumberGenerator.GetBytes(UsbSecretSizeBytes);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);

        byte[] headerBytes = BuildHeaderBytes(CurrentFormatVersion, config, salt, usbSecret, nonce);
        byte[] key = DeriveSplitKey(normalizedPaper, usbSecret, salt, config);
        byte[] plaintextJson = JsonSerializer.SerializeToUtf8Bytes(document, VaultJsonContext.Default.VaultDocument);

        try
        {
            byte[] encryptedPayload = VaultCryptoService.EncryptAesGcm(key, nonce, plaintextJson, headerBytes);
            byte[] result = new byte[HeaderSizeBytes + encryptedPayload.Length];
            headerBytes.CopyTo(result.AsSpan(0, HeaderSizeBytes));
            encryptedPayload.CopyTo(result.AsSpan(HeaderSizeBytes));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintextJson);
            CryptographicOperations.ZeroMemory(usbSecret);
        }
    }

    /// <summary>
    /// Decrypts a Cold Key recovery bundle using both the binary USB bundle and the user's Paper Code.
    /// </summary>
    public VaultDocument DecryptColdBackup(ReadOnlySpan<byte> coldFileBytes, string paperCode)
    {
        string normalizedPaper = NormalizePaperCode(paperCode);
        if (string.IsNullOrEmpty(normalizedPaper))
        {
            throw new ArgumentException("Ange din papperskod.", nameof(paperCode));
        }

        ColdKeyHeader header = ParseHeader(coldFileBytes);
        byte[] key = DeriveSplitKey(normalizedPaper, header.UsbSecret, header.Salt, header.KdfConfig);

        try
        {
            ReadOnlySpan<byte> headerAad = coldFileBytes[..HeaderSizeBytes];
            ReadOnlySpan<byte> payload = coldFileBytes[HeaderSizeBytes..];
            byte[] plaintextJson = VaultCryptoService.DecryptAesGcm(key, header.PayloadNonce, payload, headerAad);
            try
            {
                return JsonSerializer.Deserialize(plaintextJson, VaultJsonContext.Default.VaultDocument)
                    ?? throw new InvalidDataException("Cold Key-filens innehåll kunde inte tolkas.");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintextJson);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static ColdKeyHeader ParseHeader(ReadOnlySpan<byte> coldFileBytes)
    {
        if (coldFileBytes.Length < HeaderSizeBytes + VaultCryptoService.TagSizeBytes)
        {
            throw new InvalidDataException("Cold Key-filen är för liten eller skadad.");
        }

        if (!coldFileBytes[..8].SequenceEqual(MagicBytes))
        {
            throw new InvalidDataException("Ogiltig Cold Key-filsignatur.");
        }

        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(coldFileBytes[8..10]);
        if (version != CurrentFormatVersion)
        {
            throw new NotSupportedException($"Cold Key-formatversionen ({version}) stöds inte.");
        }

        int memoryKiB = BinaryPrimitives.ReadInt32LittleEndian(coldFileBytes[10..14]);
        int iterations = BinaryPrimitives.ReadInt32LittleEndian(coldFileBytes[14..18]);
        int parallelism = BinaryPrimitives.ReadInt32LittleEndian(coldFileBytes[18..22]);
        var config = new Argon2ParametersConfig(memoryKiB, iterations, parallelism);

        byte[] salt = coldFileBytes.Slice(22, SaltSizeBytes).ToArray();
        byte[] usbSecret = coldFileBytes.Slice(22 + SaltSizeBytes, UsbSecretSizeBytes).ToArray();
        byte[] nonce = coldFileBytes.Slice(22 + SaltSizeBytes + UsbSecretSizeBytes, NonceSizeBytes).ToArray();

        return new ColdKeyHeader(version, config, salt, usbSecret, nonce);
    }

    public static string BuildUsbReadmeText() =>
        """
        ================================================================
        VAULTIQ COLD KEY (USB + PAPER CODE RECOVERY)
        ================================================================

        This folder holds your encrypted Vaultiq recovery vault:
          Vaultiq-ColdRecovery.vaultiq-cold

        SECURITY NOTICE:
        - This USB drive ALONE cannot decrypt your passwords.
        - You ALWAYS need BOTH this USB file AND your handwritten
          Paper Code (never stored on this USB drive).
        - Store your Paper Code separately in a safe place.

        HOW TO RESTORE ON A NEW OR REINSTALLED COMPUTER:
        1. Install and open Vaultiq Password Manager.
        2. On the welcome / unlock screen, choose:
           "Restore with Cold Key (USB + Paper Code)".
        3. Select Vaultiq-ColdRecovery.vaultiq-cold from this USB drive.
        4. Enter your Paper Code and choose a new master password.
        ================================================================
        """;

    private static byte[] DeriveSplitKey(
        string normalizedPaperCode,
        ReadOnlySpan<byte> usbSecret,
        ReadOnlySpan<byte> salt,
        Argon2ParametersConfig config)
    {
        // Combine paper code + USB secret so neither half can derive the KEK independently.
        string combinedSecret = string.Concat(normalizedPaperCode, ":", Convert.ToBase64String(usbSecret));
        return VaultCryptoService.DeriveKeyArgon2id(combinedSecret, salt, config);
    }

    private static byte[] BuildHeaderBytes(
        ushort version,
        Argon2ParametersConfig config,
        ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> usbSecret,
        ReadOnlySpan<byte> nonce)
    {
        byte[] buf = new byte[HeaderSizeBytes];
        MagicBytes.CopyTo(buf.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(8, 2), version);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(10, 4), config.MemoryKiB);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(14, 4), config.Iterations);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(18, 4), config.Parallelism);
        int offset = 22;
        salt.CopyTo(buf.AsSpan(offset, SaltSizeBytes));
        offset += SaltSizeBytes;
        usbSecret.CopyTo(buf.AsSpan(offset, UsbSecretSizeBytes));
        offset += UsbSecretSizeBytes;
        nonce.CopyTo(buf.AsSpan(offset, NonceSizeBytes));
        return buf;
    }
}
