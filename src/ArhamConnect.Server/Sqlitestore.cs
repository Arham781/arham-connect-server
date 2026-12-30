using Microsoft.Data.Sqlite;

namespace ArhamConnect.Server.Data;

public sealed record SessionAuditRow(
    string SessionId,
    string HostPartnerId,
    string ControllerPartnerId,
    string ControllerName,
    string Status,
    string StartedAtUtc,
    string? EndedAtUtc,
    int DurationSeconds,
    string EndReason);

/// <summary>
/// Lightweight SQLite store for connection audit logs and peer metadata.
/// Passwords, hashes, auth proofs, and encryption keys are NEVER stored.
/// </summary>
public sealed class SqliteStore
{
    private readonly string _connectionString;
    private readonly ILogger<SqliteStore> _logger;

    public SqliteStore(IConfiguration configuration, ILogger<SqliteStore> logger)
    {
        _logger = logger;
        string dbPath = configuration["ArhamConnect:DatabasePath"] ?? "data/arhamconnect.db";
        string fullPath = Path.GetFullPath(dbPath);
        string? dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        _connectionString = $"Data Source={fullPath};Cache=Shared";
    }

    public async Task InitializeAsync()
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS peer_registry (
                partner_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                machine_name TEXT NOT NULL,
                os_info TEXT NOT NULL,
                client_version TEXT NOT NULL,
                last_seen_utc TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS session_audit (
                session_id TEXT PRIMARY KEY,
                host_partner_id TEXT NOT NULL,
                controller_partner_id TEXT NOT NULL,
                controller_name TEXT NOT NULL,
                status TEXT NOT NULL,
                started_at_utc TEXT NOT NULL,
                ended_at_utc TEXT NULL,
                duration_seconds INTEGER NOT NULL DEFAULT 0,
                end_reason TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_audit_started ON session_audit(started_at_utc DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_host ON session_audit(host_partner_id);
            CREATE INDEX IF NOT EXISTS idx_audit_ctrl ON session_audit(controller_partner_id);
            """;
        await cmd.ExecuteNonQueryAsync();
        _logger.LogInformation("SQLite database initialized successfully.");
    }

    public async Task UpsertPeerAsync(string partnerId, string displayName, string machineName, string osInfo, string version)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO peer_registry (partner_id, display_name, machine_name, os_info, client_version, last_seen_utc)
            VALUES ($id, $name, $machine, $os, $ver, $seen)
            ON CONFLICT(partner_id) DO UPDATE SET
                display_name = excluded.display_name,
                machine_name = excluded.machine_name,
                os_info = excluded.os_info,
                client_version = excluded.client_version,
                last_seen_utc = excluded.last_seen_utc;
            """;
        cmd.Parameters.AddWithValue("$id", partnerId);
        cmd.Parameters.AddWithValue("$name", displayName);
        cmd.Parameters.AddWithValue("$machine", machineName);
        cmd.Parameters.AddWithValue("$os", osInfo);
        cmd.Parameters.AddWithValue("$ver", version);
        cmd.Parameters.AddWithValue("$seen", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task RecordSessionStartAsync(string sessionId, string hostId, string ctrlId, string ctrlName, string status)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO session_audit (session_id, host_partner_id, controller_partner_id, controller_name, status, started_at_utc)
            VALUES ($sid, $host, $ctrl, $name, $status, $started)
            ON CONFLICT(session_id) DO UPDATE SET status = excluded.status;
            """;
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$host", hostId);
        cmd.Parameters.AddWithValue("$ctrl", ctrlId);
        cmd.Parameters.AddWithValue("$name", ctrlName);
        cmd.Parameters.AddWithValue("$status", status);
        cmd.Parameters.AddWithValue("$started", DateTimeOffset.UtcNow.ToString("O"));
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task UpdateSessionStatusAsync(string sessionId, string status, string? reason = null)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE session_audit
            SET status = $status,
                end_reason = COALESCE($reason, end_reason)
            WHERE session_id = $sid;
            """;
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$status", status);
        cmd.Parameters.AddWithValue("$reason", (object?)reason ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task RecordSessionEndAsync(string sessionId, string status, int durationSeconds, string reason)
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE session_audit
            SET status = $status,
                ended_at_utc = $ended,
                duration_seconds = $dur,
                end_reason = $reason
            WHERE session_id = $sid;
            """;
        cmd.Parameters.AddWithValue("$sid", sessionId);
        cmd.Parameters.AddWithValue("$status", status);
        cmd.Parameters.AddWithValue("$ended", DateTimeOffset.UtcNow.ToString("O"));
        cmd.Parameters.AddWithValue("$dur", Math.Max(0, durationSeconds));
        cmd.Parameters.AddWithValue("$reason", reason);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<IReadOnlyList<SessionAuditRow>> GetRecentSessionsAsync(int limit = 50)
    {
        limit = Math.Clamp(limit, 1, 200);
        var rows = new List<SessionAuditRow>();
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT session_id, host_partner_id, controller_partner_id, controller_name, status,
                   started_at_utc, ended_at_utc, duration_seconds, end_reason
            FROM session_audit
            ORDER BY started_at_utc DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);
        await using var reader = await cmd.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            rows.Add(new SessionAuditRow(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                reader.GetString(5),
                reader.IsDBNull(6) ? null : reader.GetString(6),
                reader.GetInt32(7),
                reader.GetString(8)));
        }
        return rows;
    }

    public async Task<(int TotalPeers, int TotalSessions)> GetStatsAsync()
    {
        await using var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT (SELECT COUNT(*) FROM peer_registry), (SELECT COUNT(*) FROM session_audit);";
        await using var reader = await cmd.ExecuteReaderAsync();
        if (await reader.ReadAsync())
            return (reader.GetInt32(0), reader.GetInt32(1));
        return (0, 0);
    }
}
