using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;

namespace Vaultiq.NativeHost;

internal static class Program
{
    private const string PipeName = "VaultiqNativeBridge_v1";
    private const int MaxFrameBytes = 1024 * 1024;

    private static async Task<int> Main()
    {
        using Stream stdin = Console.OpenStandardInput();
        using Stream stdout = Console.OpenStandardOutput();

        while (true)
        {
            byte[]? request = await ReadFrameAsync(stdin).ConfigureAwait(false);
            if (request is null)
            {
                return 0;
            }

            byte[] response = await ForwardToVaultiqAppAsync(request).ConfigureAwait(false);
            await WriteFrameAsync(stdout, response).ConfigureAwait(false);
        }
    }

    private static async Task<byte[]> ForwardToVaultiqAppAsync(byte[] request)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(1500).ConfigureAwait(false);

            await WriteFrameAsync(pipe, request).ConfigureAwait(false);
            byte[]? response = await ReadFrameAsync(pipe).ConfigureAwait(false);
            if (response is not null)
            {
                return response;
            }
        }
        catch (TimeoutException)
        {
            return Encoding.UTF8.GetBytes("{\"ok\":false,\"appNotRunning\":true,\"error\":\"Vaultiq desktop app is not running.\"}");
        }
        catch (Exception ex)
        {
            string escaped = ex.Message.Replace("\\", "\\\\").Replace("\"", "\\\"");
            return Encoding.UTF8.GetBytes($"{{\"ok\":false,\"error\":\"{escaped}\"}}");
        }

        return Encoding.UTF8.GetBytes("{\"ok\":false,\"error\":\"No response from Vaultiq desktop app.\"}");
    }

    private static async Task<byte[]?> ReadFrameAsync(Stream stream)
    {
        byte[] lenBuf = new byte[4];
        int readLen = await ReadExactAsync(stream, lenBuf, 0, 4).ConfigureAwait(false);
        if (readLen == 0)
        {
            return null;
        }
        if (readLen < 4)
        {
            return null;
        }

        int payloadLen = BinaryPrimitives.ReadInt32LittleEndian(lenBuf);
        if (payloadLen <= 0 || payloadLen > MaxFrameBytes)
        {
            return null;
        }

        byte[] payload = new byte[payloadLen];
        int got = await ReadExactAsync(stream, payload, 0, payloadLen).ConfigureAwait(false);
        return got == payloadLen ? payload : null;
    }

    private static async Task WriteFrameAsync(Stream stream, byte[] payload)
    {
        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(lenBuf, payload.Length);
        await stream.WriteAsync(lenBuf).ConfigureAwait(false);
        await stream.WriteAsync(payload).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int offset, int count)
    {
        int total = 0;
        while (total < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(offset + total, count - total)).ConfigureAwait(false);
            if (n == 0)
            {
                return total;
            }
            total += n;
        }
        return total;
    }
}
