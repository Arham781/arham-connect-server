using System.Security.Cryptography;
using System.Text;
using ArhamConnect.Core.Models;

namespace ArhamConnect.Server.Services;

/// <summary>
/// Generates STUN/TURN ICE server configuration including coturn HMAC-SHA1 ephemeral credentials.
/// </summary>
public sealed class TurnCredentialService
{
    private readonly IConfiguration _configuration;

    public TurnCredentialService(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public List<IceServerDto> GetIceServers(string partnerId = "anonymous")
    {
        var result = new List<IceServerDto>();

        var stunUrls = _configuration.GetSection("ArhamConnect:StunServers").Get<string[]>() ?? [];
        if (stunUrls.Length > 0)
        {
            result.Add(new IceServerDto { Urls = stunUrls.ToList() });
        }

        bool turnEnabled = _configuration.GetValue("ArhamConnect:Turn:Enabled", false);
        string secret = _configuration["ArhamConnect:Turn:SharedSecret"] ?? string.Empty;
        var turnUrls = _configuration.GetSection("ArhamConnect:Turn:Urls").Get<string[]>() ?? [];
        int ttl = Math.Clamp(_configuration.GetValue("ArhamConnect:Turn:CredentialTtlSeconds", 3600), 300, 86400);

        if (turnEnabled && !string.IsNullOrWhiteSpace(secret) && turnUrls.Length > 0)
        {
            long expiry = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + ttl;
            string username = $"{expiry}:{partnerId}";
            using var hmac = new HMACSHA1(Encoding.UTF8.GetBytes(secret));
            string credential = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(username)));

            result.Add(new IceServerDto
            {
                Urls = turnUrls.ToList(),
                Username = username,
                Credential = credential,
                TtlSeconds = ttl
            });
        }

        return result;
    }
}
