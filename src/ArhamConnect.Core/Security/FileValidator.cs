using System.Text.RegularExpressions;
using ArhamConnect.Core.Constants;

namespace ArhamConnect.Core.Security;

public sealed class FileValidationResult
{
    public bool IsValid { get; set; }
    public string SanitizedFileName { get; set; } = string.Empty;
    public bool IsDangerous { get; set; }
    public string? ErrorMessage { get; set; }
    public string? SecurityWarning { get; set; }
}

public static partial class FileValidator
{
    private static readonly HashSet<string> DangerousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".bat", ".cmd",
        ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
        ".wsh", ".msi", ".msp", ".hta", ".cpl", ".reg", ".lnk", ".jar",
        ".sh", ".app", ".dmg", ".iso", ".img", ".chm", ".msc", ".gadget"
    };

    private static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static FileValidationResult ValidateOutgoingOrIncoming(
        string? rawFileName,
        long fileSize,
        byte[]? headerBytes = null,
        long maxFileSizeBytes = SecurityConstants.DefaultMaxFileSizeBytes)
    {
        if (string.IsNullOrWhiteSpace(rawFileName))
            return Fail("File name cannot be empty.");

        if (fileSize < 0)
            return Fail("Invalid file size.");

        if (fileSize > maxFileSizeBytes)
            return Fail($"File exceeds the maximum allowed size ({fileSize / (1024 * 1024)} MB > {maxFileSizeBytes / (1024 * 1024)} MB).");

        string safeName = SanitizeFileName(rawFileName);
        if (string.IsNullOrWhiteSpace(safeName))
            return Fail("File name contains no valid characters.");

        string ext = Path.GetExtension(safeName);
        bool isDangerousExt = !string.IsNullOrEmpty(ext) && DangerousExtensions.Contains(ext);
        bool hasDoubleExtension = HasSuspiciousDoubleExtension(safeName);
        bool hasExecutableMagic = headerBytes is { Length: >= 2 } && LooksLikeExecutable(headerBytes);

        string? warning = null;
        bool isDangerous = false;

        if (isDangerousExt)
        {
            isDangerous = true;
            warning = $"Warning: '{ext}' files can execute code on Windows. Only accept files from people you completely trust.";
        }
        else if (hasDoubleExtension)
        {
            isDangerous = true;
            warning = "Warning: This file name contains a suspicious double extension and may be disguised malware.";
        }
        else if (hasExecutableMagic && !IsAllowedBinaryFormat(ext))
        {
            isDangerous = true;
            warning = "Warning: File contents appear to be an executable binary despite its file extension.";
        }

        return new FileValidationResult
        {
            IsValid = true,
            SanitizedFileName = safeName,
            IsDangerous = isDangerous,
            SecurityWarning = warning
        };
    }

    public static string SanitizeFileName(string rawFileName)
    {
        // Strip any directory traversal components
        string name = rawFileName.Replace('\\', '/');
        int slashIdx = name.LastIndexOf('/');
        if (slashIdx >= 0) name = name[(slashIdx + 1)..];

        // Remove control characters and invalid Windows filename chars
        char[] invalid = Path.GetInvalidFileNameChars();
        var cleaned = new char[name.Length];
        int pos = 0;
        foreach (char c in name)
        {
            if (char.IsControl(c) || Array.IndexOf(invalid, c) >= 0)
                continue;
            cleaned[pos++] = c;
        }

        string result = new string(cleaned, 0, pos).Trim().TrimEnd('.');
        result = MultiSpaceRegex().Replace(result, " ");

        if (string.IsNullOrWhiteSpace(result) || result == "." || result == "..")
            return string.Empty;

        string baseName = Path.GetFileNameWithoutExtension(result);
        string ext = Path.GetExtension(result);
        if (WindowsReservedNames.Contains(baseName))
            baseName = "_" + baseName;

        if (baseName.Length + ext.Length > 180)
        {
            int maxBase = Math.Max(1, 180 - ext.Length);
            baseName = baseName[..maxBase];
        }

        return baseName + ext;
    }

    public static string ResolveSafeDestinationPath(string destinationDirectory, string sanitizedFileName)
    {
        Directory.CreateDirectory(destinationDirectory);
        string fullDir = Path.GetFullPath(destinationDirectory);
        if (!fullDir.EndsWith(Path.DirectorySeparatorChar))
            fullDir += Path.DirectorySeparatorChar;

        string candidate = Path.GetFullPath(Path.Combine(fullDir, sanitizedFileName));
        if (!candidate.StartsWith(fullDir, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Blocked path traversal attempt in file transfer.");

        if (!File.Exists(candidate)) return candidate;

        string baseName = Path.GetFileNameWithoutExtension(sanitizedFileName);
        string ext = Path.GetExtension(sanitizedFileName);
        for (int i = 1; i <= 9999; i++)
        {
            string next = Path.GetFullPath(Path.Combine(fullDir, $"{baseName} ({i}){ext}"));
            if (!next.StartsWith(fullDir, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Blocked path traversal attempt.");
            if (!File.Exists(next)) return next;
        }

        return Path.Combine(fullDir, $"{Guid.NewGuid():N}{ext}");
    }

    private static bool HasSuspiciousDoubleExtension(string fileName)
    {
        string[] parts = fileName.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3) return false;
        for (int i = 1; i < parts.Length - 1; i++)
        {
            if (DangerousExtensions.Contains("." + parts[i]))
                return true;
        }
        return false;
    }

    private static bool LooksLikeExecutable(byte[] header)
    {
        // PE/MZ executable (Windows)
        if (header.Length >= 2 && header[0] == 0x4D && header[1] == 0x5A)
            return true;
        // ELF executable (Linux)
        if (header.Length >= 4 && header[0] == 0x7F && header[1] == 0x45 && header[2] == 0x4C && header[3] == 0x46)
            return true;
        // Shebang script
        if (header.Length >= 2 && header[0] == (byte)'#' && header[1] == (byte)'!')
            return true;
        return false;
    }

    private static bool IsAllowedBinaryFormat(string ext) =>
        string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(ext, ".dll", StringComparison.OrdinalIgnoreCase);

    private static FileValidationResult Fail(string message) => new()
    {
        IsValid = false,
        ErrorMessage = message
    };

    [GeneratedRegex(@"\s+")]
    private static partial Regex MultiSpaceRegex();
}
