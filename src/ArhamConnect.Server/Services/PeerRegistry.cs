using System.Collections.Concurrent;
using ArhamConnect.Core.Models;
using ArhamConnect.Core.Security;

namespace ArhamConnect.Server.Services;

public sealed class ConnectedPeer
{
    public string PartnerId { get; set; } = string.Empty;
    public string ConnectionId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string OperatingSystem { get; set; } = string.Empty;
    public string ClientVersion { get; set; } = string.Empty;
    public string PasswordSaltBase64 { get; set; } = string.Empty;
    public List<MonitorInfo> Monitors { get; set; } = [];
    public bool AllowIncomingConnections { get; set; } = true;
    public DateTimeOffset ConnectedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastHeartbeat { get; set; } = DateTimeOffset.UtcNow;
    public string? ActiveSessionId { get; set; }
}

public sealed class ActiveSessionRecord
{
    public string SessionId { get; init; } = string.Empty;
    public string HostPartnerId { get; init; } = string.Empty;
    public string HostConnectionId { get; init; } = string.Empty;
    public string ControllerPartnerId { get; init; } = string.Empty;
    public string ControllerConnectionId { get; init; } = string.Empty;
    public string ControllerDisplayName { get; init; } = string.Empty;
    public string HostRelayToken { get; init; } = string.Empty;
    public string ControllerRelayToken { get; init; } = string.Empty;
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? ApprovedAt { get; set; }
    public bool IsApproved { get; set; }
    public bool IsClosed { get; set; }
}

public sealed class PeerRegistry
{
    private readonly ConcurrentDictionary<string, ConnectedPeer> _byPartnerId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _byConnectionId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ActiveSessionRecord> _sessions = new(StringComparer.Ordinal);

    public int OnlinePeerCount => _byPartnerId.Count;
    public int ActiveSessionCount => _sessions.Values.Count(s => s.IsApproved && !s.IsClosed);

    public void Register(ConnectedPeer peer)
    {
        if (_byPartnerId.TryGetValue(peer.PartnerId, out var existing) && existing.ConnectionId != peer.ConnectionId)
        {
            _byConnectionId.TryRemove(existing.ConnectionId, out _);
        }

        _byPartnerId[peer.PartnerId] = peer;
        _byConnectionId[peer.ConnectionId] = peer.PartnerId;
    }

    public ConnectedPeer? RemoveByConnectionId(string connectionId)
    {
        if (!_byConnectionId.TryRemove(connectionId, out string? partnerId))
            return null;

        if (_byPartnerId.TryGetValue(partnerId, out var peer) && peer.ConnectionId == connectionId)
        {
            _byPartnerId.TryRemove(partnerId, out _);
            return peer;
        }
        return null;
    }

    public ConnectedPeer? GetByPartnerId(string partnerId)
    {
        string normalized = PartnerIdGenerator.Normalize(partnerId);
        return _byPartnerId.TryGetValue(normalized, out var peer) ? peer : null;
    }

    public ConnectedPeer? GetByConnectionId(string connectionId)
    {
        if (_byConnectionId.TryGetValue(connectionId, out string? partnerId))
            return GetByPartnerId(partnerId);
        return null;
    }

    public ActiveSessionRecord CreateSession(ConnectedPeer host, ConnectedPeer controller)
    {
        var session = new ActiveSessionRecord
        {
            SessionId = SecurityHelpers.CreateOpaqueToken(18),
            HostPartnerId = host.PartnerId,
            HostConnectionId = host.ConnectionId,
            ControllerPartnerId = controller.PartnerId,
            ControllerConnectionId = controller.ConnectionId,
            ControllerDisplayName = controller.DisplayName,
            HostRelayToken = SecurityHelpers.CreateOpaqueToken(24),
            ControllerRelayToken = SecurityHelpers.CreateOpaqueToken(24)
        };
        _sessions[session.SessionId] = session;
        return session;
    }

    public ActiveSessionRecord? GetSession(string sessionId)
    {
        return _sessions.TryGetValue(sessionId, out var s) ? s : null;
    }

    public ActiveSessionRecord? CloseSession(string sessionId)
    {
        if (!_sessions.TryRemove(sessionId, out var s)) return null;
        s.IsClosed = true;
        if (_byPartnerId.TryGetValue(s.HostPartnerId, out var h) && h.ActiveSessionId == sessionId)
            h.ActiveSessionId = null;
        if (_byPartnerId.TryGetValue(s.ControllerPartnerId, out var c) && c.ActiveSessionId == sessionId)
            c.ActiveSessionId = null;
        return s;
    }

    public IReadOnlyList<ActiveSessionRecord> GetSessionsForPartner(string partnerId)
    {
        return _sessions.Values
            .Where(s => s.HostPartnerId == partnerId || s.ControllerPartnerId == partnerId)
            .ToList();
    }

    public void TouchHeartbeat(string connectionId)
    {
        var peer = GetByConnectionId(connectionId);
        if (peer != null) peer.LastHeartbeat = DateTimeOffset.UtcNow;
    }

    public void CleanupExpiredPendingSessions(TimeSpan maxAge)
    {
        var cutoff = DateTimeOffset.UtcNow - maxAge;
        foreach (var kv in _sessions)
        {
            if (!kv.Value.IsApproved && kv.Value.CreatedAt < cutoff)
            {
                _sessions.TryRemove(kv.Key, out _);
            }
        }
    }
}
