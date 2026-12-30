namespace ArhamConnect.Core.Constants;

public static class BrandConstants
{
    public const string AppName = "ARHAM CONNECT";
    public const string AppTitle = "Arham Connect";
    public const string Tagline = "Connect. Control. Collaborate.";
    public const string Version = "1.0.0";
    public const string CreatorName = "Arham Khan";
    public const string CreatorCredit = "Developed with passion by Arham Khan.";
    public const string WhatsAppNumber = "+16064126131";
    public const string WhatsAppUrl = "https://wa.me/16064126131";
    public const string PrimaryHex = "#4169E1";
    public const string SecondaryNavyHex = "#0B1633";
    public const string LightBackgroundHex = "#F4F7FC";
    public const string ProtocolVersion = "1.0";
    public const string DefaultServerUrl = "http://localhost:5080";
    public const string HubPath = "/hubs/signaling";
    public const string RelayPath = "/ws/relay";
}

public static class SecurityConstants
{
    public const int PasswordMinLength = 8;
    public const int PasswordDefaultLength = 8;
    public const int PasswordMaxLength = 24;
    public const int Pbkdf2Iterations = 100_000;
    public const int SaltSizeBytes = 16;
    public const int NonceSizeBytes = 16;
    public const int AesKeySizeBytes = 32;
    public const int AesGcmNonceSizeBytes = 12;
    public const int AesGcmTagSizeBytes = 16;
    public const int MaxFailedAttempts = 5;
    public const int LockoutMinutes = 5;
    public const int ConsentTimeoutSeconds = 45;
    public const int DefaultIdleTimeoutMinutes = 30;
    public const int MaxClipboardBytes = 1024 * 1024; // 1 MB
    public const int FileChunkSizeBytes = 64 * 1024;  // 64 KB
    public const long DefaultMaxFileSizeBytes = 512L * 1024 * 1024; // 512 MB
    public const int MaxChatMessageLength = 2000;
    public const int MaxFramePayloadBytes = 12 * 1024 * 1024; // 12 MB
    public const int MaxFramesInFlight = 2;
}
