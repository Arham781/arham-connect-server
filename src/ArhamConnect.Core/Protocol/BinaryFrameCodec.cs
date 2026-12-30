using System.Buffers.Binary;
using System.Text.Json;
using ArhamConnect.Core.Constants;
using ArhamConnect.Core.Models;

namespace ArhamConnect.Core.Protocol;

public enum FrameType : byte
{
    Heartbeat = 0x01,
    VideoFrame = 0x10,
    VideoAck = 0x11,
    InputEvent = 0x20,
    StreamSettings = 0x30,
    MonitorsUpdate = 0x31,
    PermissionsUpdate = 0x32,
    ClipboardText = 0x40,
    ChatMessage = 0x50,
    FileOffer = 0x60,
    FileDecision = 0x61,
    FileChunk = 0x62,
    FileComplete = 0x63,
    FileCancel = 0x64,
    SessionClose = 0x70
}

public sealed record DecodedFrame(FrameType Type, byte[] Payload);

public static class BinaryFrameCodec
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static byte[] EncodeRaw(FrameType type, ReadOnlySpan<byte> payload)
    {
        byte[] buffer = new byte[1 + payload.Length];
        buffer[0] = (byte)type;
        payload.CopyTo(buffer.AsSpan(1));
        return buffer;
    }

    public static byte[] EncodeJson<T>(FrameType type, T value)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        return EncodeRaw(type, json);
    }

    public static T? DecodeJson<T>(ReadOnlySpan<byte> payload)
    {
        return JsonSerializer.Deserialize<T>(payload, JsonOptions);
    }

    public static DecodedFrame DecodeRaw(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 1)
            throw new InvalidDataException("Empty protocol frame.");
        return new DecodedFrame((FrameType)frame[0], frame[1..].ToArray());
    }

    /// <summary>
    /// Video frame payload layout:
    /// [1-byte MonitorIndex][4-byte Width][4-byte Height][8-byte FrameSeq][JpegBytes...]
    /// </summary>
    public static byte[] EncodeVideoFrame(int monitorIndex, int width, int height, long frameSeq, ReadOnlySpan<byte> jpegBytes)
    {
        byte[] payload = new byte[1 + 1 + 4 + 4 + 8 + jpegBytes.Length];
        payload[0] = (byte)FrameType.VideoFrame;
        payload[1] = (byte)Math.Clamp(monitorIndex, 0, 255);
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(2, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(payload.AsSpan(6, 4), height);
        BinaryPrimitives.WriteInt64BigEndian(payload.AsSpan(10, 8), frameSeq);
        jpegBytes.CopyTo(payload.AsSpan(18));
        return payload;
    }

    public static (int MonitorIndex, int Width, int Height, long FrameSeq, byte[] JpegBytes) DecodeVideoPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 17)
            throw new InvalidDataException("Invalid video frame payload.");
        int monitorIndex = payload[0];
        int width = BinaryPrimitives.ReadInt32BigEndian(payload.Slice(1, 4));
        int height = BinaryPrimitives.ReadInt32BigEndian(payload.Slice(5, 4));
        long seq = BinaryPrimitives.ReadInt64BigEndian(payload.Slice(9, 8));
        byte[] jpeg = payload[17..].ToArray();
        return (monitorIndex, width, height, seq, jpeg);
    }

    public static byte[] EncodeVideoAck(long frameSeq)
    {
        byte[] buf = new byte[9];
        buf[0] = (byte)FrameType.VideoAck;
        BinaryPrimitives.WriteInt64BigEndian(buf.AsSpan(1, 8), frameSeq);
        return buf;
    }

    public static long DecodeVideoAckPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 8) return 0;
        return BinaryPrimitives.ReadInt64BigEndian(payload[..8]);
    }

    /// <summary>
    /// File chunk payload layout:
    /// [1-byte FrameType][32-byte ASCII TransferId padded/utf8][4-byte ChunkIndex][Data...]
    /// </summary>
    public static byte[] EncodeFileChunk(string transferId, int chunkIndex, ReadOnlySpan<byte> data)
    {
        byte[] idBytes = System.Text.Encoding.ASCII.GetBytes(transferId.PadRight(32)[..32]);
        byte[] buf = new byte[1 + 32 + 4 + data.Length];
        buf[0] = (byte)FrameType.FileChunk;
        idBytes.CopyTo(buf.AsSpan(1, 32));
        BinaryPrimitives.WriteInt32BigEndian(buf.AsSpan(33, 4), chunkIndex);
        data.CopyTo(buf.AsSpan(37));
        return buf;
    }

    public static (string TransferId, int ChunkIndex, byte[] Data) DecodeFileChunkPayload(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 36)
            throw new InvalidDataException("Invalid file chunk payload.");
        string id = System.Text.Encoding.ASCII.GetString(payload[..32]).Trim();
        int index = BinaryPrimitives.ReadInt32BigEndian(payload.Slice(32, 4));
        byte[] data = payload[36..].ToArray();
        return (id, index, data);
    }

    /// <summary>
    /// Length-prefix helper for TCP stream framing: [4-byte BE length][bytes]
    /// </summary>
    public static async Task WriteLengthPrefixedAsync(Stream stream, byte[] packet, CancellationToken ct = default)
    {
        if (packet.Length > SecurityConstants.MaxFramePayloadBytes)
            throw new InvalidDataException("Frame exceeds maximum allowed size.");

        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, packet.Length);
        await stream.WriteAsync(lenBuf, ct);
        await stream.WriteAsync(packet, ct);
        await stream.FlushAsync(ct);
    }

    public static async Task<byte[]?> ReadLengthPrefixedAsync(Stream stream, CancellationToken ct = default)
    {
        byte[] lenBuf = new byte[4];
        int read = await ReadExactAsync(stream, lenBuf, ct);
        if (read == 0) return null;
        if (read < 4) throw new EndOfStreamException("Truncated frame header.");

        int length = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
        if (length <= 0 || length > SecurityConstants.MaxFramePayloadBytes)
            throw new InvalidDataException($"Invalid frame length: {length}");

        byte[] data = new byte[length];
        int bodyRead = await ReadExactAsync(stream, data, ct);
        if (bodyRead < length) throw new EndOfStreamException("Truncated frame body.");
        return data;
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), ct);
            if (n == 0) return total;
            total += n;
        }
        return total;
    }
}

public static class QualityPresetHelper
{
    public static (int JpegQuality, int MaxWidth, int MaxFps) GetParams(QualityPreset preset, AppSettings settings)
    {
        return preset switch
        {
            QualityPreset.Low => (45, 1024, 12),
            QualityPreset.Medium => (62, 1366, 18),
            QualityPreset.High => (76, 1920, 24),
            QualityPreset.Ultra => (88, 3840, 30),
            _ => (Math.Clamp(settings.CustomJpegQuality, 30, 95),
                  Math.Clamp(settings.CustomMaxWidth, 640, 3840),
                  Math.Clamp(settings.CustomMaxFps, 5, 30))
        };
    }
}
