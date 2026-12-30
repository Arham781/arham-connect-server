using System.Security.Cryptography;
using System.Text;
using ArhamConnect.Core.Constants;

namespace ArhamConnect.Core.Security;

public static class PartnerIdGenerator
{
    public static string Generate()
    {
        // Generate a 9-digit partner ID starting with 1-9
        int first = RandomNumberGenerator.GetInt32(1, 10);
        int rest = RandomNumberGenerator.GetInt32(0, 100_000_000);
        string digits = $"{first}{rest:D8}";
        return Format(digits);
    }

    public static string Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var sb = new StringBuilder(9);
        foreach (char c in raw)
        {
            if (char.IsAsciiDigit(c)) sb.Append(c);
        }
        return sb.ToString();
    }

    public static string Format(string? raw)
    {
        string d = Normalize(raw);
        if (d.Length != 9) return d;
        return $"{d[..3]} {d[3..6]} {d[6..9]}";
    }

    public static bool IsValid(string? raw)
    {
        string d = Normalize(raw);
        return d.Length == 9 && d[0] != '0';
    }
}

public static class SecurePasswordGenerator
{
    // Excluded ambiguous characters: 0, O, o, 1, I, l
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Lower = "abcdefghijkmnpqrstuvwxyz";
    private const string Digits = "23456789";
    private const string All = Upper + Lower + Digits;

    public static string Generate(int length = SecurityConstants.PasswordDefaultLength)
    {
        length = Math.Clamp(length, SecurityConstants.PasswordMinLength, SecurityConstants.PasswordMaxLength);
        char[] chars = new char[length];

        // Guarantee at least one upper, one lower, and one digit
        chars[0] = Upper[RandomNumberGenerator.GetInt32(Upper.Length)];
        chars[1] = Lower[RandomNumberGenerator.GetInt32(Lower.Length)];
        chars[2] = Digits[RandomNumberGenerator.GetInt32(Digits.Length)];

        for (int i = 3; i < length; i++)
        {
            chars[i] = All[RandomNumberGenerator.GetInt32(All.Length)];
        }

        // Fisher-Yates shuffle using CSPRNG
        for (int i = chars.Length - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string(chars);
    }
}

public static class PasswordVerifier
{
    public static byte[] CreateSalt()
    {
        return RandomNumberGenerator.GetBytes(SecurityConstants.SaltSizeBytes);
    }

    public static byte[] DeriveAuthKey(string password, byte[] salt, int iterations = SecurityConstants.Pbkdf2Iterations)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(salt);
        if (salt.Length < 8) throw new ArgumentException("Salt must be at least 8 bytes.", nameof(salt));

        return Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            32);
    }

    public static byte[] ComputeAuthProof(
        byte[] authKey,
        byte[] challengeNonce,
        string controllerEphemeralPublicKeyBase64,
        string hostEphemeralPublicKeyBase64)
    {
        using var hmac = new HMACSHA256(authKey);
        byte[] payload = BuildProofTranscript(challengeNonce, controllerEphemeralPublicKeyBase64, hostEphemeralPublicKeyBase64);
        return hmac.ComputeHash(payload);
    }

    public static bool VerifyAuthProof(
        byte[] expectedAuthKey,
        byte[] challengeNonce,
        string controllerEphemeralPublicKeyBase64,
        string hostEphemeralPublicKeyBase64,
        string providedProofBase64)
    {
        if (string.IsNullOrWhiteSpace(providedProofBase64)) return false;

        byte[] provided;
        try
        {
            provided = Convert.FromBase64String(providedProofBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] expected = ComputeAuthProof(expectedAuthKey, challengeNonce, controllerEphemeralPublicKeyBase64, hostEphemeralPublicKeyBase64);
        return CryptographicOperations.FixedTimeEquals(expected, provided);
    }

    private static byte[] BuildProofTranscript(byte[] challengeNonce, string controllerPub, string hostPub)
    {
        byte[] label = Encoding.UTF8.GetBytes("ARHAM-CONNECT-AUTH-V1|");
        byte[] sep = [(byte)'|'];
        byte[] cBytes = Encoding.UTF8.GetBytes(controllerPub ?? string.Empty);
        byte[] hBytes = Encoding.UTF8.GetBytes(hostPub ?? string.Empty);

        byte[] buf = new byte[label.Length + challengeNonce.Length + sep.Length + cBytes.Length + sep.Length + hBytes.Length];
        int offset = 0;
        Buffer.BlockCopy(label, 0, buf, offset, label.Length); offset += label.Length;
        Buffer.BlockCopy(challengeNonce, 0, buf, offset, challengeNonce.Length); offset += challengeNonce.Length;
        Buffer.BlockCopy(sep, 0, buf, offset, sep.Length); offset += sep.Length;
        Buffer.BlockCopy(cBytes, 0, buf, offset, cBytes.Length); offset += cBytes.Length;
        Buffer.BlockCopy(sep, 0, buf, offset, sep.Length); offset += sep.Length;
        Buffer.BlockCopy(hBytes, 0, buf, offset, hBytes.Length);
        return buf;
    }
}
