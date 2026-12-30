using ArhamConnect.Core.Constants;
using ArhamConnect.Core.Models;
using ArhamConnect.Core.Security;
using ArhamConnect.Server.Data;
using ArhamConnect.Server.Services;
using Microsoft.AspNetCore.SignalR;

namespace ArhamConnect.Server.Hubs;

public sealed class SignalingHub : Hub
{
    private readonly PeerRegistry _registry;
    private readonly RelayBroker _relay;
    private readonly SqliteStore _db;
    private readonly ILogger<SignalingHub> _logger;

    public SignalingHub(PeerRegistry registry, RelayBroker relay, SqliteStore db, ILogger<SignalingHub> logger)
    {
        _registry = registry;
        _relay = relay;
        _db = db;
        _logger = logger;
    }

    public async Task<PeerRegistrationResponse> RegisterPeer(PeerRegistrationRequest request)
    {
        string normalizedId = PartnerIdGenerator.Normalize(request.PartnerId);
        if (!PartnerIdGenerator.IsValid(normalizedId))
        {
            return new PeerRegistrationResponse
            {
                Success = false,
                Message = "Invalid Partner ID format. Must be 9 digits."
            };
        }

        if (string.IsNullOrWhiteSpace(request.PasswordSaltBase64))
        {
            return new PeerRegistrationResponse
            {
                Success = false,
                Message = "Missing cryptographic password salt."
            };
        }

        var peer = new ConnectedPeer
        {
            PartnerId = normalizedId,
            ConnectionId = Context.ConnectionId,
            DisplayName = string.IsNullOrWhiteSpace(request.DisplayName) ? "Windows PC" : request.DisplayName.Trim()[..Math.Min(64, request.DisplayName.Trim().Length)],
            MachineName = string.IsNullOrWhiteSpace(request.MachineName) ? "Unknown" : request.MachineName.Trim()[..Math.Min(64, request.MachineName.Trim().Length)],
            OperatingSystem = string.IsNullOrWhiteSpace(request.OperatingSystem) ? "Windows" : request.OperatingSystem.Trim()[..Math.Min(80, request.OperatingSystem.Trim().Length)],
            ClientVersion = string.IsNullOrWhiteSpace(request.ClientVersion) ? BrandConstants.Version : request.ClientVersion.Trim(),
            PasswordSaltBase64 = request.PasswordSaltBase64,
            Monitors = request.Monitors ?? [],
            AllowIncomingConnections = request.AllowIncomingConnections
        };

        _registry.Register(peer);
        await _db.UpsertPeerAsync(peer.PartnerId, peer.DisplayName, peer.MachineName, peer.OperatingSystem, peer.ClientVersion);

        _logger.LogInformation("Peer registered: {PartnerId} ({DisplayName})", PartnerIdGenerator.Format(peer.PartnerId), peer.DisplayName);

        return new PeerRegistrationResponse
        {
            Success = true,
            Message = "Registered with Arham Connect signaling server.",
            ConnectionId = Context.ConnectionId,
            ServerVersion = BrandConstants.Version
        };
    }

    public Task UpdatePeerStatus(string passwordSaltBase64, bool allowIncoming, List<MonitorInfo> monitors)
    {
        var peer = _registry.GetByConnectionId(Context.ConnectionId);
        if (peer == null) return Task.CompletedTask;

        if (!string.IsNullOrWhiteSpace(passwordSaltBase64))
            peer.PasswordSaltBase64 = passwordSaltBase64;
        peer.AllowIncomingConnections = allowIncoming;
        if (monitors is { Count: > 0 })
            peer.Monitors = monitors;
        peer.LastHeartbeat = DateTimeOffset.UtcNow;
        return Task.CompletedTask;
    }

    public Task Heartbeat()
    {
        _registry.TouchHeartbeat(Context.ConnectionId);
        return Task.CompletedTask;
    }

    public async Task<SessionChallengeResponse> RequestChallenge(SessionChallengeRequest request)
    {
        _registry.CleanupExpiredPendingSessions(TimeSpan.FromMinutes(2));

        var controller = _registry.GetByConnectionId(Context.ConnectionId);
        if (controller == null)
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "NOT_REGISTERED",
                ErrorMessage = "Your client is not registered with the signaling server."
            };
        }

        string targetId = PartnerIdGenerator.Normalize(request.TargetPartnerId);
        if (!PartnerIdGenerator.IsValid(targetId))
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "INVALID_ID",
                ErrorMessage = "Please enter a valid 9-digit Partner ID."
            };
        }

        if (targetId == controller.PartnerId)
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "SELF_CONNECT",
                ErrorMessage = "You cannot connect to your own Partner ID."
            };
        }

        var host = _registry.GetByPartnerId(targetId);
        if (host == null)
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "OFFLINE",
                ErrorMessage = "Partner is offline or not found. Verify the Partner ID and ensure Arham Connect is open on the remote PC."
            };
        }

        if (!host.AllowIncomingConnections)
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "INCOMING_DISABLED",
                ErrorMessage = "The remote computer is currently not accepting incoming connections."
            };
        }

        if (!string.IsNullOrEmpty(host.ActiveSessionId))
        {
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "BUSY",
                ErrorMessage = "The remote computer is already in an active session."
            };
        }

        var session = _registry.CreateSession(host, controller);
        request.ControllerPartnerId = controller.PartnerId;
        request.ControllerDisplayName = controller.DisplayName;
        request.ControllerMachineName = controller.MachineName;

        try
        {
            // Ask host to generate ephemeral ECDH public key and challenge nonce (never sends password)
            var hostResponse = await Clients.Client(host.ConnectionId)
                .InvokeAsync<SessionChallengeResponse>("OnChallengeRequested", session.SessionId, request, CancellationToken.None);

            if (!hostResponse.Accepted)
            {
                _registry.CloseSession(session.SessionId);
                return hostResponse;
            }

            hostResponse.SessionId = session.SessionId;
            hostResponse.HostDisplayName = host.DisplayName;
            hostResponse.HostMachineName = host.MachineName;
            return hostResponse;
        }
        catch (Exception ex)
        {
            _registry.CloseSession(session.SessionId);
            _logger.LogWarning(ex, "Challenge invocation failed for host {HostId}", targetId);
            return new SessionChallengeResponse
            {
                Accepted = false,
                ErrorCode = "HOST_UNREACHABLE",
                ErrorMessage = "Unable to reach the remote computer. Please try again."
            };
        }
    }

    public async Task<SessionDecisionResponse> SubmitAuth(SessionAuthRequest request)
    {
        var session = _registry.GetSession(request.SessionId);
        if (session == null || session.ControllerConnectionId != Context.ConnectionId)
        {
            return new SessionDecisionResponse
            {
                SessionId = request.SessionId,
                Approved = false,
                Reason = "Invalid or expired session challenge."
            };
        }

        var host = _registry.GetByPartnerId(session.HostPartnerId);
        var controller = _registry.GetByPartnerId(session.ControllerPartnerId);
        if (host == null || controller == null)
        {
            _registry.CloseSession(session.SessionId);
            return new SessionDecisionResponse
            {
                SessionId = request.SessionId,
                Approved = false,
                Reason = "Partner disconnected before session approval."
            };
        }

        await _db.RecordSessionStartAsync(
            session.SessionId,
            session.HostPartnerId,
            session.ControllerPartnerId,
            session.ControllerDisplayName,
            "PendingConsent");

        // Enforce server-side trusted identity metadata
        request.ControllerPartnerId = controller.PartnerId;
        request.ControllerDisplayName = controller.DisplayName;
        request.ControllerMachineName = controller.MachineName;

        try
        {
            // Host verifies HMAC auth proof locally AND prompts explicit ConsentDialog
            var decision = await Clients.Client(host.ConnectionId)
                .InvokeAsync<SessionDecisionResponse>("OnAuthAndConsentRequested", request, CancellationToken.None);

            decision.SessionId = session.SessionId;
            if (!decision.Approved)
            {
                await _db.RecordSessionEndAsync(session.SessionId, "Denied", 0, decision.Reason);
                _registry.CloseSession(session.SessionId);
                return decision;
            }

            session.IsApproved = true;
            session.ApprovedAt = DateTimeOffset.UtcNow;
            host.ActiveSessionId = session.SessionId;
            controller.ActiveSessionId = session.SessionId;

            _relay.RegisterRoom(session.SessionId, session.HostRelayToken, session.ControllerRelayToken);
            await _db.UpdateSessionStatusAsync(session.SessionId, "Active");

            decision.RelayEndpointPath = BrandConstants.RelayPath;
            decision.ControllerRelayToken = session.ControllerRelayToken;
            // Send host its relay token privately
            decision.HostRelayToken = string.Empty;

            await Clients.Client(host.ConnectionId).SendAsync("OnSessionActivated", new SessionDecisionResponse
            {
                SessionId = session.SessionId,
                Approved = true,
                Reason = "Approved",
                GrantedPermissions = decision.GrantedPermissions,
                Monitors = decision.Monitors,
                RelayEndpointPath = BrandConstants.RelayPath,
                HostRelayToken = session.HostRelayToken,
                DirectEndpoint = decision.DirectEndpoint,
                UseDirectP2P = decision.UseDirectP2P
            });

            _logger.LogInformation("Session {SessionId} approved: {Controller} -> {Host}",
                session.SessionId,
                PartnerIdGenerator.Format(session.ControllerPartnerId),
                PartnerIdGenerator.Format(session.HostPartnerId));

            return decision;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Consent flow failed for session {SessionId}", session.SessionId);
            await _db.RecordSessionEndAsync(session.SessionId, "Failed", 0, "Consent timeout or host disconnected");
            _registry.CloseSession(session.SessionId);
            return new SessionDecisionResponse
            {
                SessionId = request.SessionId,
                Approved = false,
                Reason = "Remote user did not respond in time or disconnected."
            };
        }
    }

    public async Task ForwardWebRtcSignal(SignalEnvelope envelope)
    {
        var session = _registry.GetSession(envelope.SessionId);
        if (session == null || !session.IsApproved) return;

        string? targetConnectionId = null;
        if (Context.ConnectionId == session.HostConnectionId)
            targetConnectionId = session.ControllerConnectionId;
        else if (Context.ConnectionId == session.ControllerConnectionId)
            targetConnectionId = session.HostConnectionId;

        if (targetConnectionId != null)
        {
            await Clients.Client(targetConnectionId).SendAsync("OnWebRtcSignal", envelope);
        }
    }

    public async Task EndSession(string sessionId, string reason)
    {
        var session = _registry.GetSession(sessionId);
        if (session == null) return;

        if (Context.ConnectionId != session.HostConnectionId && Context.ConnectionId != session.ControllerConnectionId)
            return;

        string endedBy = Context.ConnectionId == session.HostConnectionId
            ? session.HostPartnerId
            : session.ControllerPartnerId;

        string otherConn = Context.ConnectionId == session.HostConnectionId
            ? session.ControllerConnectionId
            : session.HostConnectionId;

        await CloseSessionInternalAsync(session, endedBy, otherConn, reason);
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        var peer = _registry.RemoveByConnectionId(Context.ConnectionId);
        if (peer != null)
        {
            _logger.LogInformation("Peer disconnected: {PartnerId}", PartnerIdGenerator.Format(peer.PartnerId));
            var sessions = _registry.GetSessionsForPartner(peer.PartnerId);
            foreach (var session in sessions)
            {
                string otherConn = peer.PartnerId == session.HostPartnerId
                    ? session.ControllerConnectionId
                    : session.HostConnectionId;
                await CloseSessionInternalAsync(session, peer.PartnerId, otherConn, "Partner disconnected");
            }
        }
        await base.OnDisconnectedAsync(exception);
    }

    private async Task CloseSessionInternalAsync(ActiveSessionRecord session, string endedByPartnerId, string otherConn, string reason)
    {
        _registry.CloseSession(session.SessionId);
        _relay.CloseRoom(session.SessionId);

        int duration = session.ApprovedAt.HasValue
            ? (int)(DateTimeOffset.UtcNow - session.ApprovedAt.Value).TotalSeconds
            : 0;

        string status = session.IsApproved ? "Completed" : "Cancelled";
        await _db.RecordSessionEndAsync(session.SessionId, status, duration, reason ?? "Session ended");

        await Clients.Client(otherConn).SendAsync("OnSessionEnded", new SessionEndNotice
        {
            SessionId = session.SessionId,
            EndedByPartnerId = endedByPartnerId,
            Reason = string.IsNullOrWhiteSpace(reason) ? "Session ended by partner." : reason
        });
    }
}
