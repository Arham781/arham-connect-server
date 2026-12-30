using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ArhamConnect.Core.Constants;

namespace ArhamConnect.Core.Security;

/// <summary>
/// Ephemeral ECDH P-256 key agreement + HKDF-SHA256 + AES-256-GCM end-to-end session encryption.
/// Ensures even the relay server cannot inspect screen frames, input events, chat, clipboard, or files.
/// </summary>
public sealed class EcdhKeyExchange : IDisposable
{
    private readonly ECDiffieHellman _ecdh;
    private bool _disposed;

    public EcdhKeyExchange()
    {
        _ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    }

    public string ExportPublicKeyBase64()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return Convert.ToBase64String(_ecdh.PublicKey.ExportSubjectPublicKeyInfo());
    }

    public byte[] DeriveSessionKey(string peerPublicKeyBase64, byte[] challengeNonce, string sessionId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] peerBytes = Convert.FromBase64String(peerPublicKeyBase64);
        using var peerEcdh = ECDiffieHellman.Create();
        peerEcdh.ImportSubjectPublicKeyInfo(peerBytes, out _);

        byte[] sharedSecret = _ecdh.DeriveRawSecretAgreement(peerEcdh.PublicKey);
        try
        {
            byte[] info = Encoding.UTF8.GetBytes($"ArhamConnect-E2EE-v1|{sessionId}");
            return HKDF.DeriveKey(
                HashAlgorithmName.SHA256,
                sharedSecret,
                SecurityConstants.AesKeySizeBytes,
                challengeNonce,
                info);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _ecdh.Dispose();
            _disposed = true;
        }
    }
}

/// <summary>
/// Stateful AES-256-GCM frame cipher with monotonic sequence counters to prevent replay attacks.
/// Wire format: [8-byte Sequence][16-byte Tag][Ciphertext...]
/// Nonce = [4-byte DirectionPrefix][8-byte Sequence] (12 bytes total).
/// </summary>
public sealed class SessionCipher : IDisposable
{
    private readonly AesGcm _aesGcm;
    private readonly byte[] _key;
    private readonly uint _sendPrefix;
    private readonly uint _recvPrefix;
    private long _sendSeq;
    private long _highestRecvSeq = -1;
    private readonly object _sendLock = new();
    private readonly object _recvLock = new();
    private bool _disposed;

    public SessionCipher(byte[] sessionKey, bool isHost)
    {
        if (sessionKey.Length != SecurityConstants.AesKeySizeBytes)
            throw new ArgumentException("Session key must be 32 bytes.", nameof(sessionKey));

        _key = sessionKey.ToArray();
        _aesGcm = new AesGcm(_key, SecurityConstants.AesGcmTagSizeBytes);
        // Strictly disjoint nonce spaces for Host->Controller and Controller->Host
        _sendPrefix = isHost ? 0xA1B2C3D4u : 0x5E6F7A8Bu;
        _recvPrefix = isHost ? 0x5E6F7A8Bu : 0xA1B2C3D4u;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        long seq;
        lock (_sendLock)
        {
            seq = Interlocked.Increment(ref _sendSeq);
        }

        byte[] output = new byte[8 + SecurityConstants.AesGcmTagSizeBytes + plaintext.Length];
        Span<byte> seqSpan = output.AsSpan(0, 8);
        Span<byte> tagSpan = output.AsSpan(8, SecurityConstants.AesGcmTagSizeBytes);
        Span<byte> cipherSpan = output.AsSpan(8 + SecurityConstants.AesGcmTagSizeBytes);

        BinaryPrimitives.WriteInt64BigEndian(seqSpan, seq);

        Span<byte> nonce = stackalloc byte[SecurityConstants.AesGcmNonceSizeBytes];
        BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], _sendPrefix);
        BinaryPrimitives.WriteInt64BigEndian(nonce[4..], seq);

        _aesGcm.Encrypt(nonce, plaintext, cipherSpan, tagSpan, associatedData: seqSpan);
        return output;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> packet)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        const int headerSize = 8 + SecurityConstants.AesGcmTagSizeBytes;
        if (packet.Length < headerSize)
            throw new CryptographicException("Encrypted packet too short.");

        ReadOnlySpan<byte> seqSpan = packet[..8];
        ReadOnlySpan<byte> tagSpan = packet.Slice(8, SecurityConstants.AesGcmTagSizeBytes);
        ReadOnlySpan<byte> cipherSpan = packet[headerSize..];

        long seq = BinaryPrimitives.ReadInt64BigEndian(seqSpan);
        if (seq <= 0)
            throw new CryptographicException("Invalid packet sequence number.");

        lock (_recvLock)
        {
            if (seq <= _highestRecvSeq)
                throw new CryptographicException("Replay detected: stale or duplicate sequence number.");
        }

        Span<byte> nonce = stackalloc byte[SecurityConstants.AesGcmNonceSizeBytes];
        BinaryPrimitives.WriteUInt32BigEndian(nonce[..4], _recvPrefix);
        BinaryPrimitives.WriteInt64BigEndian(nonce[4..], seq);

        byte[] plaintext = new byte[cipherSpan.Length];
        _aesGcm.Decrypt(nonce, cipherSpan, tagSpan, plaintext, associatedData: seqSpan);

        lock (_recvLock)
        {
            if (seq > _highestRecvSeq)
                _highestRecvSeq = seq;
        }

        return plaintext;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _aesGcm.Dispose();
            CryptographicOperations.ZeroMemory(_key);
            _disposed = true;
        }
    }
}

public static class SecurityHelpers
{
    public static string ComputeSha256Hex(byte[] data)
    {
        return Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
    }

    public static async Task<string> ComputeFileSha256HexAsync(string path, CancellationToken ct = default)
    {
        await using var stream = File.OpenRead(path);
        byte[] hash = await SHA256.HashDataAsync(stream, ct);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public static string RedactSensitive(string value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        if (value.Length <= 2) return "**";
        return new string('*', value.Length);
    }

    public static string CreateOpaqueToken(int bytes = 24)
    {
        return Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
    }
}
