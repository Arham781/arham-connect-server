namespace ArhamConnect.Core.Models;

public enum InputEventType : byte
{
    MouseMove = 1,
    MouseDown = 2,
    MouseUp = 3,
    MouseWheel = 4,
    MouseDoubleClick = 5,
    KeyDown = 6,
    KeyUp = 7,
    ReleaseAll = 8
}

public enum MouseButtonKind : byte
{
    None = 0,
    Left = 1,
    Right = 2,
    Middle = 3,
    XButton1 = 4,
    XButton2 = 5
}

public sealed class RemoteInputEvent
{
    public InputEventType Type { get; set; }
    public double NormalizedX { get; set; } // 0.0 .. 1.0 relative to active monitor
    public double NormalizedY { get; set; } // 0.0 .. 1.0 relative to active monitor
    public MouseButtonKind Button { get; set; }
    public int WheelDelta { get; set; }
    public int VirtualKey { get; set; }
    public ushort ScanCode { get; set; }
    public bool IsExtendedKey { get; set; }
    public int MonitorIndex { get; set; }
}

public sealed class ChatMessage
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string SenderPartnerId { get; set; } = string.Empty;
    public string SenderName { get; set; } = string.Empty;
    public string Text { get; set; } = string.Empty;
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public bool IsSystem { get; set; }
    public bool IsLocal { get; set; }
}

public sealed class ClipboardPayload
{
    public string Text { get; set; } = string.Empty;
    public string Sha256Hex { get; set; } = string.Empty;
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class StreamSettingsCommand
{
    public int MonitorIndex { get; set; }
    public int JpegQuality { get; set; } = 70; // 30..95
    public int MaxWidth { get; set; } = 1920;
    public int MaxFps { get; set; } = 20;
    public bool ShowCursor { get; set; } = true;
    public bool RequestKeyFrame { get; set; }
}

public sealed class FileTransferOffer
{
    public string TransferId { get; set; } = Guid.NewGuid().ToString("N");
    public string FileName { get; set; } = string.Empty;
    public long FileSize { get; set; }
    public string Sha256Hex { get; set; } = string.Empty;
    public string ContentType { get; set; } = "application/octet-stream";
    public bool IsDangerousExtension { get; set; }
    public string? SecurityWarning { get; set; }
    public int TotalChunks { get; set; }
    public string Direction { get; set; } = "upload"; // upload (controller->host) or download (host->controller)
}

public sealed class FileTransferDecision
{
    public string TransferId { get; set; } = string.Empty;
    public bool Accepted { get; set; }
    public string Reason { get; set; } = string.Empty;
}

public sealed class FileTransferComplete
{
    public string TransferId { get; set; } = string.Empty;
    public bool Success { get; set; }
    public string Sha256Hex { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public sealed class FileTransferStatusItem
{
    public string TransferId { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public long TotalBytes { get; set; }
    public long TransferredBytes { get; set; }
    public string Direction { get; set; } = "Upload";
    public string Status { get; set; } = "Pending";
    public string SavedPath { get; set; } = string.Empty;
    public bool VerifiedHash { get; set; }
    public string? Warning { get; set; }
    public DateTimeOffset Timestamp { get; set; } = DateTimeOffset.UtcNow;
    public double ProgressPercent => TotalBytes <= 0
        ? (Status.StartsWith("Completed", StringComparison.OrdinalIgnoreCase) ? 100 : 0)
        : Math.Min(100, (double)TransferredBytes / TotalBytes * 100.0);
    public string FormattedSize => FormatBytes(TotalBytes);

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        double kb = bytes / 1024.0;
        if (kb < 1024) return $"{kb:F1} KB";
        double mb = kb / 1024.0;
        if (mb < 1024) return $"{mb:F2} MB";
        return $"{mb / 1024.0:F2} GB";
    }
}

public sealed class ConnectionHistoryEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string PartnerId { get; set; } = string.Empty;
    public string PartnerName { get; set; } = string.Empty;
    public string Direction { get; set; } = "Outgoing"; // Outgoing | Incoming
    public string Status { get; set; } = "Completed"; // Completed | Denied | Failed | Interrupted
    public DateTimeOffset StartedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? EndedAt { get; set; }
    public int DurationSeconds { get; set; }
    public int FilesTransferred { get; set; }
    public string Notes { get; set; } = string.Empty;

    public string DurationDisplay
    {
        get
        {
            var ts = TimeSpan.FromSeconds(Math.Max(0, DurationSeconds));
            return ts.TotalHours >= 1
                ? $"{(int)ts.TotalHours}h {ts.Minutes:D2}m {ts.Seconds:D2}s"
                : $"{ts.Minutes:D2}m {ts.Seconds:D2}s";
        }
    }
}

public sealed class AppSettings
{
    public string DisplayName { get; set; } = Environment.MachineName;
    public string ServerUrl { get; set; } = Constants.BrandConstants.DefaultServerUrl;
    public string Language { get; set; } = "English";
    public bool StartWithWindows { get; set; } = false;
    public bool MinimizeToTray { get; set; } = false;
    public bool AutoReconnect { get; set; } = true;
    public int AutoReconnectMaxAttempts { get; set; } = 5;
    public bool AllowIncomingConnections { get; set; } = true;
    public bool RequireExplicitConsent { get; set; } = true; // Never disabled silently
    public bool AutoRegeneratePasswordAfterSession { get; set; } = true;
    public int PasswordLength { get; set; } = 8;
    public int IdleTimeoutMinutes { get; set; } = 30;
    public QualityPreset QualityPreset { get; set; } = QualityPreset.High;
    public int CustomJpegQuality { get; set; } = 75;
    public int CustomMaxFps { get; set; } = 20;
    public int CustomMaxWidth { get; set; } = 1920;
    public bool ShowRemoteCursor { get; set; } = true;
    public bool EnableClipboardSyncByDefault { get; set; } = true;
    public bool EnableFileTransferByDefault { get; set; } = true;
    public bool EnableSoundNotifications { get; set; } = true;
    public bool EnableDesktopNotifications { get; set; } = true;
    public bool PreferDirectLanConnection { get; set; } = true;
    public int DirectListenPort { get; set; } = 0; // 0 = auto ephemeral port
    public bool RequireTlsForRemoteServers { get; set; } = true;
    public string DownloadDirectory { get; set; } = string.Empty;
    public string PersistedPartnerId { get; set; } = string.Empty;
    public bool AllowDangerousFilesWithWarning { get; set; } = true;
}
