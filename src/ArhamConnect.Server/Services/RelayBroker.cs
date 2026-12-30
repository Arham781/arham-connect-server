using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;

namespace ArhamConnect.Server.Services;

/// <summary>
/// Zero-knowledge encrypted binary relay broker.
/// Pairs Host and Controller WebSockets for an approved SessionId using one-time tokens
/// and forwards opaque AES-256-GCM frames without ever decrypting or storing payload content.
/// </summary>
public sealed class RelayBroker
{
    private sealed class RelayRoom
    {
        public string SessionId { get; init; } = string.Empty;
        public string HostToken { get; init; } = string.Empty;
        public string ControllerToken { get; init; } = string.Empty;
        public WebSocket? HostSocket { get; set; }
        public WebSocket? ControllerSocket { get; set; }
        public SemaphoreSlim HostSendLock { get; } = new(1, 1);
        public SemaphoreSlim ControllerSendLock { get; } = new(1, 1);
        public object Sync { get; } = new();
    }

    private readonly ConcurrentDictionary<string, RelayRoom> _rooms = new(StringComparer.Ordinal);
    private readonly ILogger<RelayBroker> _logger;
    private readonly int _maxMessageBytes;

    public RelayBroker(IConfiguration configuration, ILogger<RelayBroker> logger)
    {
        _logger = logger;
        _maxMessageBytes = configuration.GetValue("ArhamConnect:MaxRelayBytesPerMessage", 12 * 1024 * 1024);
    }

    public int ActiveRelayRooms => _rooms.Count;

    public void RegisterRoom(string sessionId, string hostToken, string controllerToken)
    {
        _rooms[sessionId] = new RelayRoom
        {
            SessionId = sessionId,
            HostToken = hostToken,
            ControllerToken = controllerToken
        };
    }

    public void CloseRoom(string sessionId)
    {
        if (!_rooms.TryRemove(sessionId, out var room)) return;
        _ = SafeCloseAsync(room.HostSocket, "Session closed");
        _ = SafeCloseAsync(room.ControllerSocket, "Session closed");
    }

    public async Task HandleWebSocketAsync(HttpContext context, string sessionId, string role, string token)
    {
        if (!_rooms.TryGetValue(sessionId, out var room))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        bool isHost = string.Equals(role, "host", StringComparison.OrdinalIgnoreCase);
        string expectedToken = isHost ? room.HostToken : room.ControllerToken;
        if (!FixedTimeEqualsUtf8(expectedToken, token))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        lock (room.Sync)
        {
            if (isHost) room.HostSocket = socket;
            else room.ControllerSocket = socket;
        }

        _logger.LogInformation("Relay participant joined session {SessionId} as {Role}", sessionId, isHost ? "host" : "controller");

        byte[] buffer = new byte[64 * 1024];
        using var ms = new MemoryStream();

        try
        {
            while (socket.State == WebSocketState.Open && !context.RequestAborted.IsCancellationRequested)
            {
                ms.SetLength(0);
                WebSocketReceiveResult result;
                do
                {
                    result = await socket.ReceiveAsync(buffer, context.RequestAborted);
                    if (result.MessageType == WebSocketMessageType.Close)
                        return;

                    if (ms.Length + result.Count > _maxMessageBytes)
                    {
                        _logger.LogWarning("Relay frame exceeded limit in session {SessionId}", sessionId);
                        await SafeCloseAsync(socket, "Frame too large");
                        return;
                    }

                    ms.Write(buffer, 0, result.Count);
                } while (!result.EndOfMessage);

                if (result.MessageType != WebSocketMessageType.Binary || ms.Length == 0)
                    continue;

                WebSocket? target;
                SemaphoreSlim targetLock;
                lock (room.Sync)
                {
                    target = isHost ? room.ControllerSocket : room.HostSocket;
                    targetLock = isHost ? room.ControllerSendLock : room.HostSendLock;
                }

                if (target is not { State: WebSocketState.Open })
                    continue;

                if (ms.TryGetBuffer(out ArraySegment<byte> seg))
                {
                    await targetLock.WaitAsync(context.RequestAborted);
                    try
                    {
                        if (target.State == WebSocketState.Open)
                            await target.SendAsync(seg, WebSocketMessageType.Binary, true, context.RequestAborted);
                    }
                    finally
                    {
                        targetLock.Release();
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal disconnect
        }
        catch (WebSocketException)
        {
            // Peer dropped
        }
        catch (IOException)
        {
            // Remote end closed socket abruptly
        }
        catch (ObjectDisposedException)
        {
            // Socket disposed during session shutdown
        }
        finally
        {
            lock (room.Sync)
            {
                if (isHost && ReferenceEquals(room.HostSocket, socket)) room.HostSocket = null;
                if (!isHost && ReferenceEquals(room.ControllerSocket, socket)) room.ControllerSocket = null;
            }
            _logger.LogInformation("Relay participant left session {SessionId} as {Role}", sessionId, isHost ? "host" : "controller");
        }
    }

    private static bool FixedTimeEqualsUtf8(string a, string b)
    {
        if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b)) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
    }

    private static async Task SafeCloseAsync(WebSocket? socket, string reason)
    {
        if (socket == null) return;
        try
        {
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
                await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, reason, CancellationToken.None);
        }
        catch
        {
            // Ignore close errors
        }
    }
}
