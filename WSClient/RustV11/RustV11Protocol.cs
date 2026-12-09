using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WSClient.RustV11
{
    internal enum RustTunnelKind
    {
        Unknown,
        Tcp,
        ReverseSocks5
    }

    internal sealed class RustTunnelInfo
    {
        internal RustTunnelInfo(RustTunnelKind kind, string host, int port, string? id = null)
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentException("Tunnel host is required.", nameof(host));
            if (port <= 0 || port > ushort.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(port));

            Kind = kind;
            Host = host.Length > 2 && host[0] == '[' && host[host.Length - 1] == ']'
                ? host.Substring(1, host.Length - 2)
                : host;
            Port = port;
            Id = id ?? Guid.NewGuid().ToString();
        }

        internal RustTunnelKind Kind { get; }
        internal string Host { get; }
        internal int Port { get; }
        internal string Id { get; }
    }

    internal static class RustV11Protocol
    {
        internal const string JwtHeaderPrefix = "authorization.bearer.";
        private static readonly byte[] ProcessSigningKey = CreateSigningKey();

        internal static string CreateToken(RustTunnelInfo tunnel)
        {
            return CreateToken(tunnel, ProcessSigningKey);
        }

        internal static string CreateToken(RustTunnelInfo tunnel, byte[] signingKey)
        {
            if (tunnel == null)
                throw new ArgumentNullException(nameof(tunnel));
            if (signingKey == null || signingKey.Length == 0)
                throw new ArgumentException("A signing key is required.", nameof(signingKey));

            object protocol;
            switch (tunnel.Kind)
            {
                case RustTunnelKind.Tcp:
                    protocol = new Dictionary<string, object>
                    {
                        ["Tcp"] = new Dictionary<string, object> { ["proxy_protocol"] = false }
                    };
                    break;
                case RustTunnelKind.ReverseSocks5:
                    protocol = new Dictionary<string, object>
                    {
                        ["ReverseSocks5"] = new Dictionary<string, object?>
                        {
                            ["timeout"] = null,
                            ["credentials"] = null
                        }
                    };
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(tunnel), "Unsupported Rust tunnel protocol.");
            }

            var claims = new Dictionary<string, object>
            {
                ["id"] = tunnel.Id,
                ["p"] = protocol,
                ["r"] = tunnel.Host,
                ["rp"] = tunnel.Port
            };

            var header = Base64UrlEncode(Encoding.UTF8.GetBytes("{\"typ\":\"JWT\",\"alg\":\"HS256\"}"));
            var payload = Base64UrlEncode(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(claims)));
            var input = header + "." + payload;
            byte[] signature;
            using (var hmac = new HMACSHA256(signingKey))
                signature = hmac.ComputeHash(Encoding.ASCII.GetBytes(input));

            return input + "." + Base64UrlEncode(signature);
        }

        internal static RustTunnelInfo ParseToken(string token)
        {
            if (string.IsNullOrWhiteSpace(token))
                throw new FormatException("Rust tunnel JWT is empty.");

            var parts = token.Split('.');
            if (parts.Length != 3)
                throw new FormatException("Rust tunnel JWT must have three segments.");

            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(Base64UrlDecode(parts[1]));
            }
            catch (Exception ex) when (ex is FormatException || ex is JsonException)
            {
                throw new FormatException("Rust tunnel JWT payload is invalid.", ex);
            }

            using (document)
            {
                var root = document.RootElement;
                var id = root.GetProperty("id").GetString();
                var host = root.GetProperty("r").GetString();
                var port = root.GetProperty("rp").GetInt32();
                var protocol = root.GetProperty("p");
                var kind = RustTunnelKind.Unknown;

                if (protocol.ValueKind == JsonValueKind.Object)
                {
                    if (protocol.TryGetProperty("Tcp", out _))
                        kind = RustTunnelKind.Tcp;
                    else if (protocol.TryGetProperty("ReverseSocks5", out _))
                        kind = RustTunnelKind.ReverseSocks5;
                }

                return new RustTunnelInfo(kind, host!, port, id);
            }
        }

        internal static string EventsPath(string pathPrefix)
        {
            var prefix = string.IsNullOrWhiteSpace(pathPrefix) ? "v1" : pathPrefix.Trim().Trim('/');
            if (prefix.Length == 0 || prefix.IndexOfAny(new[] { '/', '?', '#', ' ', '\r', '\n' }) >= 0)
                throw new ArgumentException("Rust WebSocket path prefix must be a single path segment.", nameof(pathPrefix));
            foreach (var character in prefix)
            {
                var valid = character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
                    character >= '0' && character <= '9' || character == '-' || character == '_' || character == '.';
                if (!valid)
                    throw new ArgumentException("Rust WebSocket path prefix must contain only ASCII letters, digits, '-', '_' or '.'.", nameof(pathPrefix));
            }
            return "/" + prefix + "/events";
        }

        internal static string Base64UrlEncode(byte[] value)
        {
            return Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        internal static byte[] Base64UrlDecode(string value)
        {
            var base64 = value.Replace('-', '+').Replace('_', '/');
            switch (base64.Length % 4)
            {
                case 2:
                    base64 += "==";
                    break;
                case 3:
                    base64 += "=";
                    break;
                case 1:
                    throw new FormatException("Invalid base64url length.");
            }
            return Convert.FromBase64String(base64);
        }

        private static byte[] CreateSigningKey()
        {
            var key = new byte[32];
            using (var random = RandomNumberGenerator.Create())
                random.GetBytes(key);
            return key;
        }
    }
}
