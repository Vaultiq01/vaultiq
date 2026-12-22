using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using PasswordVault.Core.Models;
using PasswordVault.Core.Serialization;

namespace PasswordVault.Core.Crypto;

/// <summary>
/// Argon2id key derivation and AES-256-GCM authenticated encryption for vault files.
/// </summary>
public sealed class VaultCryptoService
{
    public const int KeySizeBytes = 32;
    public const int SaltSizeBytes = 16;
    public const int NonceSizeBytes = 12;
    public const int TagSizeBytes = 16;
    public const int WrappedDekSizeBytes = KeySizeBytes + TagSizeBytes; // 48
    public const int KekAadSizeBytes = 38;
    public const int HeaderSizeBytes = 110;
    public const ushort CurrentFormatVersion = 1;

    private static ReadOnlySpan<byte> MagicBytes => "PVALV1\0\0"u8;

    /// <summary>
    /// Initializes a new encrypted vault and returns serialized bytes plus an unlocked handle.
    /// </summary>
    public (byte[] FileBytes, UnlockedVault Unlocked) CreateNewVault(
        string masterPassword,
        VaultDocument? initialDocument = null,
        Argon2ParametersConfig? kdfConfig = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        var config = ValidateKdfConfig(kdfConfig ?? Argon2ParametersConfig.Default);
        var doc = initialDocument?.Clone() ?? new VaultDocument();

        byte[] dek = RandomNumberGenerator.GetBytes(KeySizeBytes);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] kekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] vaultNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] kek = DeriveKeyArgon2id(masterPassword, salt, config);

        try
        {
            byte[] headerBuffer = new byte[HeaderSizeBytes];
            WriteHeaderPrefix(headerBuffer, CurrentFormatVersion, config, salt);
            kekNonce.CopyTo(headerBuffer.AsSpan(38, NonceSizeBytes));

            byte[] wrappedDek = EncryptAesGcm(
                kek,
                kekNonce,
                dek,
                headerBuffer.AsSpan(0, KekAadSizeBytes));

            wrappedDek.CopyTo(headerBuffer.AsSpan(50, WrappedDekSizeBytes));
            vaultNonce.CopyTo(headerBuffer.AsSpan(98, NonceSizeBytes));

            var header = new VaultHeader(CurrentFormatVersion, config, salt, kekNonce, wrappedDek, vaultNonce);
            byte[] fileBytes = SerializeAndEncryptPayload(headerBuffer, dek, vaultNonce, doc);
            var unlocked = new UnlockedVault(doc, dek, header);
            return (fileBytes, unlocked);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    /// <summary>
    /// Unlocks an encrypted vault file using the master password (via Argon2id + AES-256-GCM).
    /// </summary>
    public UnlockedVault UnlockWithPassword(ReadOnlySpan<byte> fileBytes, string masterPassword)
    {
        ArgumentException.ThrowIfNullOrEmpty(masterPassword);

        VaultHeader header = ParseHeader(fileBytes);
        byte[] kek = DeriveKeyArgon2id(masterPassword, header.Salt, header.KdfConfig);

        byte[]? dek = null;
        try
        {
            dek = DecryptAesGcm(
                kek,
                header.KekNonce,
                header.WrappedDek,
                fileBytes[..KekAadSizeBytes]);

            return UnlockWithDekInternal(fileBytes, header, dek);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            if (dek is not null)
            {
                CryptographicOperations.ZeroMemory(dek);
            }
        }
    }

    /// <summary>
    /// Unlocks an encrypted vault file directly using a device-protected DEK (e.g. from Android Keystore or Windows Hello).
    /// </summary>
    public UnlockedVault UnlockWithDek(ReadOnlySpan<byte> fileBytes, ReadOnlySpan<byte> dek)
    {
        if (dek.Length != KeySizeBytes)
        {
            throw new ArgumentException("DEK must be 32 bytes.", nameof(dek));
        }

        VaultHeader header = ParseHeader(fileBytes);
        return UnlockWithDekInternal(fileBytes, header, dek);
    }

    /// <summary>
    /// Re-encrypts the vault payload with a fresh 96-bit nonce using the current in-memory DEK.
    /// </summary>
    public byte[] SaveVault(UnlockedVault vault)
    {
        ArgumentNullException.ThrowIfNull(vault);

        byte[] newVaultNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        var updatedHeader = vault.Header with { VaultNonce = newVaultNonce };
        byte[] headerBytes = BuildHeaderBytes(updatedHeader);

        byte[] fileBytes = SerializeAndEncryptPayload(
            headerBytes,
            vault.GetDekSpan(),
            newVaultNonce,
            vault.Document);

        vault.Header = updatedHeader;
        return fileBytes;
    }

    /// <summary>
    /// Re-wraps the existing DEK under a new master password (generating a new Argon2id salt and nonces).
    /// </summary>
    public byte[] ChangeMasterPassword(
        UnlockedVault vault,
        string newMasterPassword,
        Argon2ParametersConfig? kdfConfig = null)
    {
        ArgumentNullException.ThrowIfNull(vault);
        ArgumentException.ThrowIfNullOrEmpty(newMasterPassword);

        var config = ValidateKdfConfig(kdfConfig ?? vault.Header.KdfConfig);
        byte[] newSalt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] newKekNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] newVaultNonce = RandomNumberGenerator.GetBytes(NonceSizeBytes);
        byte[] newKek = DeriveKeyArgon2id(newMasterPassword, newSalt, config);

        try
        {
            byte[] headerBytes = new byte[HeaderSizeBytes];
            WriteHeaderPrefix(headerBytes, CurrentFormatVersion, config, newSalt);
            newKekNonce.CopyTo(headerBytes.AsSpan(38, NonceSizeBytes));

            byte[] wrappedDek = EncryptAesGcm(
                newKek,
                newKekNonce,
                vault.GetDekSpan(),
                headerBytes.AsSpan(0, KekAadSizeBytes));

            wrappedDek.CopyTo(headerBytes.AsSpan(50, WrappedDekSizeBytes));
            newVaultNonce.CopyTo(headerBytes.AsSpan(98, NonceSizeBytes));

            var updatedHeader = new VaultHeader(
                CurrentFormatVersion,
                config,
                newSalt,
                newKekNonce,
                wrappedDek,
                newVaultNonce);

            byte[] fileBytes = SerializeAndEncryptPayload(
                headerBytes,
                vault.GetDekSpan(),
                newVaultNonce,
                vault.Document);

            vault.Header = updatedHeader;
            return fileBytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(newKek);
        }
    }

    /// <summary>
    /// Reads and validates the header of an encrypted vault file without decrypting it.
    /// </summary>
    public static VaultHeader ParseHeader(ReadOnlySpan<byte> fileBytes)
    {
        if (fileBytes.Length < HeaderSizeBytes + TagSizeBytes)
        {
            throw new InvalidDataException("Vault file is too small or corrupted.");
        }

        if (!fileBytes[..8].SequenceEqual(MagicBytes))
        {
            throw new InvalidDataException("Invalid vault file magic header.");
        }

        ushort version = BinaryPrimitives.ReadUInt16LittleEndian(fileBytes[8..10]);
        if (version != CurrentFormatVersion)
        {
            throw new NotSupportedException($"Unsupported vault format version: {version}.");
        }

        int memoryKiB = BinaryPrimitives.ReadInt32LittleEndian(fileBytes[10..14]);
        int iterations = BinaryPrimitives.ReadInt32LittleEndian(fileBytes[14..18]);
        int parallelism = BinaryPrimitives.ReadInt32LittleEndian(fileBytes[18..22]);
        var kdfConfig = ValidateKdfConfig(new Argon2ParametersConfig(memoryKiB, iterations, parallelism));

        byte[] salt = fileBytes.Slice(22, SaltSizeBytes).ToArray();
        byte[] kekNonce = fileBytes.Slice(38, NonceSizeBytes).ToArray();
        byte[] wrappedDek = fileBytes.Slice(50, WrappedDekSizeBytes).ToArray();
        byte[] vaultNonce = fileBytes.Slice(98, NonceSizeBytes).ToArray();

        return new VaultHeader(version, kdfConfig, salt, kekNonce, wrappedDek, vaultNonce);
    }

    public static byte[] DeriveKeyArgon2id(
        string masterPassword,
        ReadOnlySpan<byte> salt,
        Argon2ParametersConfig config)
    {
        ValidateKdfConfig(config);
        byte[] passwordBytes = Encoding.UTF8.GetBytes(masterPassword);
        byte[] derivedKey = new byte[KeySizeBytes];

        try
        {
            var parameters = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithMemoryAsKB(config.MemoryKiB)
                .WithIterations(config.Iterations)
                .WithParallelism(config.Parallelism)
                .WithSalt(salt.ToArray())
                .Build();

            var generator = new Argon2BytesGenerator();
            generator.Init(parameters);
            generator.GenerateBytes(passwordBytes, derivedKey);
            return derivedKey;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    public static byte[] EncryptAesGcm(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> aad)
    {
        byte[] output = new byte[plaintext.Length + TagSizeBytes];
        Span<byte> ciphertext = output.AsSpan(0, plaintext.Length);
        Span<byte> tag = output.AsSpan(plaintext.Length, TagSizeBytes);

        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        return output;
    }

    public static byte[] DecryptAesGcm(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertextAndTag,
        ReadOnlySpan<byte> aad)
    {
        if (ciphertextAndTag.Length < TagSizeBytes)
        {
            throw new CryptographicException("Ciphertext is truncated.");
        }

        int cipherLength = ciphertextAndTag.Length - TagSizeBytes;
        ReadOnlySpan<byte> ciphertext = ciphertextAndTag[..cipherLength];
        ReadOnlySpan<byte> tag = ciphertextAndTag[cipherLength..];
        byte[] plaintext = new byte[cipherLength];

        using var aes = new AesGcm(key, TagSizeBytes);
        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
        return plaintext;
    }

    private static UnlockedVault UnlockWithDekInternal(
        ReadOnlySpan<byte> fileBytes,
        VaultHeader header,
        ReadOnlySpan<byte> dek)
    {
        ReadOnlySpan<byte> headerAad = fileBytes[..HeaderSizeBytes];
        ReadOnlySpan<byte> payload = fileBytes[HeaderSizeBytes..];

        byte[] plaintextJson = DecryptAesGcm(dek, header.VaultNonce, payload, headerAad);
        try
        {
            var doc = JsonSerializer.Deserialize(plaintextJson, VaultJsonContext.Default.VaultDocument)
                ?? throw new InvalidDataException("Vault JSON payload could not be parsed.");
            return new UnlockedVault(doc, dek.ToArray(), header);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextJson);
        }
    }

    private static byte[] SerializeAndEncryptPayload(
        ReadOnlySpan<byte> headerBytes,
        ReadOnlySpan<byte> dek,
        ReadOnlySpan<byte> vaultNonce,
        VaultDocument document)
    {
        byte[] plaintextJson = JsonSerializer.SerializeToUtf8Bytes(document, VaultJsonContext.Default.VaultDocument);
        try
        {
            byte[] encryptedPayload = EncryptAesGcm(dek, vaultNonce, plaintextJson, headerBytes);
            byte[] result = new byte[HeaderSizeBytes + encryptedPayload.Length];
            headerBytes.CopyTo(result.AsSpan(0, HeaderSizeBytes));
            encryptedPayload.CopyTo(result.AsSpan(HeaderSizeBytes));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextJson);
        }
    }

    private static byte[] BuildHeaderBytes(VaultHeader header)
    {
        byte[] buffer = new byte[HeaderSizeBytes];
        WriteHeaderPrefix(buffer, header.FormatVersion, header.KdfConfig, header.Salt);
        header.KekNonce.CopyTo(buffer.AsSpan(38, NonceSizeBytes));
        header.WrappedDek.CopyTo(buffer.AsSpan(50, WrappedDekSizeBytes));
        header.VaultNonce.CopyTo(buffer.AsSpan(98, NonceSizeBytes));
        return buffer;
    }

    private static void WriteHeaderPrefix(
        Span<byte> buffer,
        ushort version,
        Argon2ParametersConfig config,
        ReadOnlySpan<byte> salt)
    {
        MagicBytes.CopyTo(buffer[..8]);
        BinaryPrimitives.WriteUInt16LittleEndian(buffer[8..10], version);
        BinaryPrimitives.WriteInt32LittleEndian(buffer[10..14], config.MemoryKiB);
        BinaryPrimitives.WriteInt32LittleEndian(buffer[14..18], config.Iterations);
        BinaryPrimitives.WriteInt32LittleEndian(buffer[18..22], config.Parallelism);
        salt.CopyTo(buffer.Slice(22, SaltSizeBytes));
    }

    private static Argon2ParametersConfig ValidateKdfConfig(Argon2ParametersConfig config)
    {
        if (config.MemoryKiB < 8192 || config.MemoryKiB > 2_097_152)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "Argon2 memory must be between 8 MiB and 2 GiB.");
        }

        if (config.Iterations < 1 || config.Iterations > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "Argon2 iterations must be between 1 and 100.");
        }

        if (config.Parallelism < 1 || config.Parallelism > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(config), "Argon2 parallelism must be between 1 and 64.");
        }

        return config;
    }
}
