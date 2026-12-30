namespace ArhamConnect.Core.Models;

public enum ConnectionState
{
    Disconnected,
    ConnectingToServer,
    Ready,
    Authenticating,
    AwaitingConsent,
    ConnectedHost,
    ConnectedController,
    Reconnecting,
    Error
}

public enum QualityPreset
{
    Auto,
    Low,
    Medium,
    High,
    Ultra
}

public enum ScreenScaleMode
{
    FitToWindow,
    Original100,
    Scale75,
    Scale50
}

public sealed class MonitorInfo
{
    public int Index { get; set; }
    public string DeviceName { get; set; } = string.Empty;
    public int Left { get; set; }
    public int Top { get; set; }
    public int Width { get; set; }
    public int Height { get; set; }
    public bool IsPrimary { get; set; }
    public string DisplayLabel => $"Monitor {Index + 1} ({Width}×{Height}{(IsPrimary ? ", Primary" : "")})";
}

public sealed class PeerRegistrationRequest
{
    public string PartnerId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string OperatingSystem { get; set; } = string.Empty;
    public string ClientVersion { get; set; } = string.Empty;
    public string PasswordSaltBase64 { get; set; } = string.Empty;
    public List<MonitorInfo> Monitors { get; set; } = [];
    public bool AllowIncomingConnections { get; set; } = true;
}

public sealed class PeerRegistrationResponse
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public string ConnectionId { get; set; } = string.Empty;
    public string ServerVersion { get; set; } = string.Empty;
    public string? DirectRelayToken { get; set; }
}

public sealed class SessionPermissions
{
    public bool AllowMouseControl { get; set; } = true;
    public bool AllowKeyboardControl { get; set; } = true;
    public bool AllowClipboardSync { get; set; } = true;
    public bool AllowFileTransfer { get; set; } = true;
    public bool AllowChat { get; set; } = true;

    public SessionPermissions Clone() => new()
    {
        AllowMouseControl = AllowMouseControl,
        AllowKeyboardControl = AllowKeyboardControl,
        AllowClipboardSync = AllowClipboardSync,
        AllowFileTransfer = AllowFileTransfer,
        AllowChat = AllowChat
    };

    public static SessionPermissions ViewOnly() => new()
    {
        AllowMouseControl = false,
        AllowKeyboardControl = false,
        AllowClipboardSync = false,
        AllowFileTransfer = false,
        AllowChat = true
    };
}

public sealed class SessionChallengeRequest
{
    public string TargetPartnerId { get; set; } = string.Empty;
    public string ControllerPartnerId { get; set; } = string.Empty;
    public string ControllerDisplayName { get; set; } = string.Empty;
    public string ControllerMachineName { get; set; } = string.Empty;
}

public sealed class SessionChallengeResponse
{
    public bool Accepted { get; set; }
    public string ErrorCode { get; set; } = string.Empty;
    public string ErrorMessage { get; set; } = string.Empty;
    public string SessionId { get; set; } = string.Empty;
    public string PasswordSaltBase64 { get; set; } = string.Empty;
    public string ChallengeNonceBase64 { get; set; } = string.Empty;
    public string HostEphemeralPublicKeyBase64 { get; set; } = string.Empty;
    public string HostDisplayName { get; set; } = string.Empty;
    public string HostMachineName { get; set; } = string.Empty;
    public int RetryAfterSeconds { get; set; }
}

public sealed class SessionAuthRequest
{
    public string SessionId { get; set; } = string.Empty;
    public string TargetPartnerId { get; set; } = string.Empty;
    public string ControllerPartnerId { get; set; } = string.Empty;
    public string ControllerDisplayName { get; set; } = string.Empty;
    public string ControllerMachineName { get; set; } = string.Empty;
    public string ControllerEphemeralPublicKeyBase64 { get; set; } = string.Empty;
    public string AuthProofBase64 { get; set; } = string.Empty;
    public SessionPermissions RequestedPermissions { get; set; } = new();
    public string? ControllerDirectEndpoint { get; set; }
}

public sealed class SessionDecisionResponse
{
    public string SessionId { get; set; } = string.Empty;
    public bool Approved { get; set; }
    public string Reason { get; set; } = string.Empty;
    public SessionPermissions GrantedPermissions { get; set; } = SessionPermissions.ViewOnly();
    public List<MonitorInfo> Monitors { get; set; } = [];
    public string RelayEndpointPath { get; set; } = string.Empty;
    public string HostRelayToken { get; set; } = string.Empty;
    public string ControllerRelayToken { get; set; } = string.Empty;
    public string? DirectEndpoint { get; set; }
    public bool UseDirectP2P { get; set; }
}

public sealed class SessionEndNotice
{
    public string SessionId { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public string EndedByPartnerId { get; set; } = string.Empty;
}

public sealed class IceServerDto
{
    public List<string> Urls { get; set; } = [];
    public string? Username { get; set; }
    public string? Credential { get; set; }
    public int? TtlSeconds { get; set; }
}

public sealed class SignalEnvelope
{
    public string SessionId { get; set; } = string.Empty;
    public string Type { get; set; } = string.Empty; // "offer", "answer", "candidate"
    public string PayloadJson { get; set; } = string.Empty;
}
