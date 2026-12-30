using System.Threading.RateLimiting;
using ArhamConnect.Core.Constants;
using ArhamConnect.Server.Data;
using ArhamConnect.Server.Hubs;
using ArhamConnect.Server.Services;
using Microsoft.AspNetCore.RateLimiting;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton<SqliteStore>();
builder.Services.AddSingleton<PeerRegistry>();
builder.Services.AddSingleton<RelayBroker>();
builder.Services.AddSingleton<TurnCredentialService>();

builder.Services.AddSignalR(options =>
{
    options.EnableDetailedErrors = builder.Environment.IsDevelopment();
    options.MaximumReceiveMessageSize = 256 * 1024;
    options.KeepAliveInterval = TimeSpan.FromSeconds(15);
    options.ClientTimeoutInterval = TimeSpan.FromSeconds(45);
});

var allowedOrigins = builder.Configuration.GetSection("ArhamConnect:AllowedOrigins").Get<string[]>() ?? [];
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        if (allowedOrigins.Length > 0)
            policy.WithOrigins(allowedOrigins).AllowAnyHeader().AllowAnyMethod().AllowCredentials();
        else
            policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();
    });
});

int ratePerMinute = builder.Configuration.GetValue("ArhamConnect:RateLimitPerMinute", 120);
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
    {
        string key = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = ratePerMinute,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 20
        });
    });
});

var app = builder.Build();

var db = app.Services.GetRequiredService<SqliteStore>();
await db.InitializeAsync();

// Security headers middleware
app.Use(async (context, next) =>
{
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "strict-origin-when-cross-origin";
    context.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});

if (app.Configuration.GetValue("ArhamConnect:RequireHttpsRedirect", false))
{
    app.UseHttpsRedirection();
}

app.UseCors();
app.UseRateLimiter();
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseWebSockets(new WebSocketOptions
{
    KeepAliveInterval = TimeSpan.FromSeconds(15)
});

// Zero-knowledge encrypted binary relay endpoint
app.Map(BrandConstants.RelayPath, async (HttpContext context, RelayBroker broker) =>
{
    string sessionId = context.Request.Query["sessionId"].ToString();
    string role = context.Request.Query["role"].ToString();
    string token = context.Request.Query["token"].ToString();

    if (string.IsNullOrWhiteSpace(sessionId) || string.IsNullOrWhiteSpace(role) || string.IsNullOrWhiteSpace(token))
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
    }

    await broker.HandleWebSocketAsync(context, sessionId, role, token);
});

app.MapHub<SignalingHub>(BrandConstants.HubPath);

// REST API endpoints
app.MapGet("/api/health", async (PeerRegistry registry, RelayBroker broker, SqliteStore store) =>
{
    var stats = await store.GetStatsAsync();
    return Results.Ok(new
    {
        status = "healthy",
        service = BrandConstants.AppTitle,
        version = BrandConstants.Version,
        onlinePeers = registry.OnlinePeerCount,
        activeSessions = registry.ActiveSessionCount,
        activeRelayRooms = broker.ActiveRelayRooms,
        registeredDevicesTotal = stats.TotalPeers,
        sessionsTotal = stats.TotalSessions,
        timestampUtc = DateTimeOffset.UtcNow
    });
});

app.MapGet("/api/version", (IConfiguration config) => Results.Ok(new
{
    product = BrandConstants.AppTitle,
    latestVersion = config["ArhamConnect:LatestClientVersion"] ?? BrandConstants.Version,
    minimumVersion = config["ArhamConnect:MinimumClientVersion"] ?? BrandConstants.Version,
    downloadUrl = config["ArhamConnect:InstallerDownloadUrl"] ?? "/downloads/ArhamConnect-Setup-1.0.0-x64.exe",
    releaseNotes = config["ArhamConnect:ReleaseNotes"] ?? "Initial release.",
    creator = BrandConstants.CreatorName
}));

app.MapGet("/api/ice-servers", (TurnCredentialService turn, string? partnerId) =>
{
    var servers = turn.GetIceServers(string.IsNullOrWhiteSpace(partnerId) ? "anonymous" : partnerId);
    return Results.Ok(new { iceServers = servers });
});

app.MapGet("/api/sessions/audit", async (SqliteStore store, int? limit) =>
{
    var rows = await store.GetRecentSessionsAsync(limit ?? 50);
    return Results.Ok(rows);
});

app.MapGet("/api/download/info", (IWebHostEnvironment env, IConfiguration config) =>
{
    string fileName = "ArhamConnect-Setup-1.0.0-x64.exe";
    string path = Path.Combine(env.WebRootPath ?? "wwwroot", "downloads", fileName);
    bool existsLocally = File.Exists(path);
    string? configuredUrl = config["ArhamConnect:InstallerDownloadUrl"];
    long configuredSize = config.GetValue<long>("ArhamConnect:InstallerSizeBytes", 0);

    bool isExternalUrl = !string.IsNullOrWhiteSpace(configuredUrl) &&
                         (configuredUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                          configuredUrl.StartsWith("http://", StringComparison.OrdinalIgnoreCase));

    bool available = existsLocally || isExternalUrl;
    long size = existsLocally ? new FileInfo(path).Length : configuredSize;
    string? url = existsLocally ? $"/downloads/{fileName}" : (isExternalUrl ? configuredUrl : null);

    return Results.Ok(new
    {
        available,
        fileName,
        version = config["ArhamConnect:LatestClientVersion"] ?? BrandConstants.Version,
        platform = "Windows 10 / 11 (64-bit)",
        sizeBytes = size,
        downloadUrl = url
    });
});

app.Run();

public partial class Program { }
