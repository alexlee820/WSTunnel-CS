using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace WSClient.RustV11
{
    /// <summary>
    /// Minimal RFC6455 client transport which also exposes HTTP upgrade response headers.
    /// ClientWebSocket on .NET Framework 4.8 cannot expose the reverse tunnel Cookie header.
    /// </summary>
    internal sealed class RustWebSocket : IDisposable
    {
        private const int MaximumFrameSize = 64 * 1024 * 1024;
        private readonly TcpClient tcpClient;
        private readonly Stream stream;
        private readonly SemaphoreSlim writeLock = new SemaphoreSlim(1, 1);
        private readonly RandomNumberGenerator random = RandomNumberGenerator.Create();
        private readonly bool maskOutgoing;
        private byte[]? pendingPayload;
        private int pendingOffset;
        private int pendingCount;
        private int closeSent;
        private int disposed;

        private RustWebSocket(
            TcpClient tcpClient,
            Stream stream,
            Dictionary<string, string> responseHeaders,
            bool maskOutgoing)
        {
            this.tcpClient = tcpClient;
            this.stream = stream;
            this.maskOutgoing = maskOutgoing;
            ResponseHeaders = responseHeaders;
        }

        internal IReadOnlyDictionary<string, string> ResponseHeaders { get; }
        internal bool IsClosed { get; private set; }

        internal static async Task<RustWebSocket> ConnectAsync(
            Uri server,
            string pathPrefix,
            RustTunnelInfo tunnel,
            bool verifyCertificate,
            bool maskFrames,
            CancellationToken cancellationToken)
        {
            if (server == null)
                throw new ArgumentNullException(nameof(server));
            if (tunnel == null)
                throw new ArgumentNullException(nameof(tunnel));
            if (!string.Equals(server.Scheme, "ws", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(server.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Rust server URI must use ws:// or wss://.", nameof(server));

            var client = new TcpClient();
            Stream? connectionStream = null;
            using (cancellationToken.Register(() =>
            {
                try { client.Dispose(); } catch { }
            }))
            {
                try
                {
                    client.NoDelay = true;
                    await client.ConnectAsync(server.IdnHost, server.Port).ConfigureAwait(false);
                    connectionStream = client.GetStream();

                    if (string.Equals(server.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
                    {
                        var ssl = verifyCertificate
                            ? new SslStream(connectionStream, false)
                            : new SslStream(connectionStream, false, AcceptAnyCertificate);
                        connectionStream = ssl;
                        await ssl.AuthenticateAsClientAsync(
                            server.IdnHost,
                            null,
                            SslProtocols.Tls12,
                            false).ConfigureAwait(false);
                    }

                    var websocketKey = CreateWebSocketKey();
                    var token = RustV11Protocol.CreateToken(tunnel);
                    var path = RustV11Protocol.EventsPath(pathPrefix);
                    var request =
                        "GET " + path + " HTTP/1.1\r\n" +
                        "Host: " + HostHeader(server) + "\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Key: " + websocketKey + "\r\n" +
                        "Sec-WebSocket-Version: 13\r\n" +
                        "Sec-WebSocket-Protocol: v1, " + RustV11Protocol.JwtHeaderPrefix + token + "\r\n" +
                        "\r\n";
                    var requestBytes = Encoding.ASCII.GetBytes(request);
                    await connectionStream.WriteAsync(requestBytes, 0, requestBytes.Length, cancellationToken).ConfigureAwait(false);
                    await connectionStream.FlushAsync(cancellationToken).ConfigureAwait(false);

                    var response = await ReadHttpResponseAsync(connectionStream, cancellationToken).ConfigureAwait(false);
                    if (response.StatusCode != 101)
                        throw new InvalidOperationException("Rust server rejected WebSocket upgrade with HTTP " + response.StatusCode + ".");
                    ValidateWebSocketResponse(response, websocketKey);

                    return new RustWebSocket(client, connectionStream, response.Headers, maskFrames);
                }
                catch
                {
                    connectionStream?.Dispose();
                    client.Dispose();
                    throw;
                }
            }
        }

        internal async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));
            if (count == 0)
                return 0;

            while (true)
            {
                if (pendingCount > 0)
                {
                    var copied = Math.Min(count, pendingCount);
                    Buffer.BlockCopy(pendingPayload!, pendingOffset, buffer, offset, copied);
                    pendingOffset += copied;
                    pendingCount -= copied;
                    if (pendingCount == 0)
                        pendingPayload = null;
                    return copied;
                }

                if (IsClosed || disposed != 0)
                    return 0;

                Frame frame;
                try
                {
                    frame = await ReadFrameAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (EndOfStreamException)
                {
                    IsClosed = true;
                    return 0;
                }

                switch (frame.Opcode)
                {
                    case 0x0: // continuation
                    case 0x1: // text (Rust treats it as bytes)
                    case 0x2: // binary
                        if (frame.Payload.Length == 0)
                            continue;
                        pendingPayload = frame.Payload;
                        pendingOffset = 0;
                        pendingCount = frame.Payload.Length;
                        break;
                    case 0x8: // close
                        IsClosed = true;
                        try { await CloseAsync(cancellationToken).ConfigureAwait(false); } catch { }
                        return 0;
                    case 0x9: // ping
                        await WriteFrameAsync(0xA, frame.Payload, cancellationToken).ConfigureAwait(false);
                        break;
                    case 0xA: // pong
                        break;
                    default:
                        throw new InvalidDataException("Unsupported WebSocket opcode: " + frame.Opcode);
                }
            }
        }

        internal Task SendAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            if (buffer == null)
                throw new ArgumentNullException(nameof(buffer));
            if (offset < 0 || count < 0 || offset + count > buffer.Length)
                throw new ArgumentOutOfRangeException(nameof(offset));
            if (IsClosed || disposed != 0)
                throw new InvalidOperationException("WebSocket is closed.");

            var payload = new byte[count];
            Buffer.BlockCopy(buffer, offset, payload, 0, count);
            return WriteFrameAsync(0x2, payload, cancellationToken);
        }

        internal async Task CloseAsync(CancellationToken cancellationToken)
        {
            if (disposed != 0 || Interlocked.Exchange(ref closeSent, 1) != 0)
                return;
            IsClosed = true;
            await WriteFrameAsync(0x8, Array.Empty<byte>(), cancellationToken).ConfigureAwait(false);
        }

        private async Task<Frame> ReadFrameAsync(CancellationToken cancellationToken)
        {
            var header = await ReadExactAsync(2, cancellationToken).ConfigureAwait(false);
            var final = (header[0] & 0x80) != 0;
            var opcode = (byte)(header[0] & 0x0F);
            var masked = (header[1] & 0x80) != 0;
            long length = header[1] & 0x7F;

            if (length == 126)
            {
                var extended = await ReadExactAsync(2, cancellationToken).ConfigureAwait(false);
                length = (extended[0] << 8) | extended[1];
            }
            else if (length == 127)
            {
                var extended = await ReadExactAsync(8, cancellationToken).ConfigureAwait(false);
                length = 0;
                for (var i = 0; i < extended.Length; i++)
                    length = (length << 8) | extended[i];
            }

            if (length < 0 || length > MaximumFrameSize)
                throw new InvalidDataException("WebSocket frame exceeds the 64 MiB limit.");
            if (opcode >= 0x8 && (!final || length > 125))
                throw new InvalidDataException("Invalid fragmented WebSocket control frame.");

            var mask = masked ? await ReadExactAsync(4, cancellationToken).ConfigureAwait(false) : null;
            var payload = await ReadExactAsync((int)length, cancellationToken).ConfigureAwait(false);
            if (masked)
            {
                for (var i = 0; i < payload.Length; i++)
                    payload[i] ^= mask![i % 4];
            }

            return new Frame(opcode, payload);
        }

        private async Task WriteFrameAsync(byte opcode, byte[] payload, CancellationToken cancellationToken)
        {
            await writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (disposed != 0)
                    throw new ObjectDisposedException(nameof(RustWebSocket));

                var extendedLength = payload.Length <= 125 ? 0 : payload.Length <= ushort.MaxValue ? 2 : 8;
                var payloadOffset = 2 + extendedLength + (maskOutgoing ? 4 : 0);
                var frame = new byte[payloadOffset + payload.Length];
                frame[0] = (byte)(0x80 | opcode);
                var lengthCode = payload.Length <= 125 ? payload.Length : payload.Length <= ushort.MaxValue ? 126 : 127;
                frame[1] = (byte)((maskOutgoing ? 0x80 : 0) | lengthCode);

                var position = 2;
                if (extendedLength == 2)
                {
                    frame[position++] = (byte)(payload.Length >> 8);
                    frame[position++] = (byte)payload.Length;
                }
                else if (extendedLength == 8)
                {
                    for (var i = 7; i >= 0; i--)
                        frame[position++] = (byte)((long)payload.Length >> (i * 8));
                }

                if (maskOutgoing)
                {
                    var mask = new byte[4];
                    random.GetBytes(mask);
                    Buffer.BlockCopy(mask, 0, frame, position, mask.Length);
                    for (var i = 0; i < payload.Length; i++)
                        frame[payloadOffset + i] = (byte)(payload[i] ^ mask[i % 4]);
                }
                else
                {
                    Buffer.BlockCopy(payload, 0, frame, payloadOffset, payload.Length);
                }

                await stream.WriteAsync(frame, 0, frame.Length, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                try { writeLock.Release(); }
                catch (ObjectDisposedException) { }
            }
        }

        private async Task<byte[]> ReadExactAsync(int count, CancellationToken cancellationToken)
        {
            var result = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                var read = await stream.ReadAsync(result, offset, count - offset, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException("WebSocket connection closed unexpectedly.");
                offset += read;
            }
            return result;
        }

        private static async Task<HttpUpgradeResponse> ReadHttpResponseAsync(
            Stream stream,
            CancellationToken cancellationToken)
        {
            var bytes = new List<byte>(1024);
            var single = new byte[1];
            while (bytes.Count < 65536)
            {
                var read = await stream.ReadAsync(single, 0, 1, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    throw new EndOfStreamException("Server closed the HTTP upgrade request.");
                bytes.Add(single[0]);
                var count = bytes.Count;
                if (count >= 4 && bytes[count - 4] == 13 && bytes[count - 3] == 10 && bytes[count - 2] == 13 && bytes[count - 1] == 10)
                    break;
            }

            if (bytes.Count >= 65536)
                throw new InvalidDataException("HTTP upgrade response headers are too large.");

            var lines = Encoding.ASCII.GetString(bytes.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0)
                throw new InvalidDataException("Empty HTTP upgrade response.");
            var statusParts = lines[0].Split(' ');
            if (statusParts.Length < 2 || !int.TryParse(statusParts[1], out var statusCode))
                throw new InvalidDataException("Invalid HTTP upgrade status line: " + lines[0]);

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 1; i < lines.Length; i++)
            {
                var separator = lines[i].IndexOf(':');
                if (separator <= 0)
                    continue;
                var name = lines[i].Substring(0, separator).Trim();
                var value = lines[i].Substring(separator + 1).Trim();
                headers[name] = headers.TryGetValue(name, out var existing) ? existing + "," + value : value;
            }
            return new HttpUpgradeResponse(statusCode, headers);
        }

        private static void ValidateWebSocketResponse(HttpUpgradeResponse response, string websocketKey)
        {
            if (!response.Headers.TryGetValue("Upgrade", out var upgrade) ||
                upgrade.IndexOf("websocket", StringComparison.OrdinalIgnoreCase) < 0)
                throw new InvalidDataException("Rust server omitted the WebSocket Upgrade response header.");
            if (!response.Headers.TryGetValue("Connection", out var connection) ||
                connection.IndexOf("upgrade", StringComparison.OrdinalIgnoreCase) < 0)
                throw new InvalidDataException("Rust server omitted the Connection: Upgrade response header.");

            if (!response.Headers.TryGetValue("Sec-WebSocket-Accept", out var accept))
                throw new InvalidDataException("Rust server omitted Sec-WebSocket-Accept.");

            string expected;
            using (var sha1 = SHA1.Create())
            {
                expected = Convert.ToBase64String(sha1.ComputeHash(
                    Encoding.ASCII.GetBytes(websocketKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
            }
            if (!string.Equals(accept.Trim(), expected, StringComparison.Ordinal))
                throw new InvalidDataException("Rust server returned an invalid Sec-WebSocket-Accept value.");

            if (!response.Headers.TryGetValue("Sec-WebSocket-Protocol", out var protocol) ||
                !string.Equals(protocol.Trim(), "v1", StringComparison.Ordinal))
                throw new InvalidDataException("Rust server did not select the v1 WebSocket subprotocol.");
        }

        private static string HostHeader(Uri server)
        {
            var host = server.Host.Contains(":") ? "[" + server.Host.Trim('[', ']') + "]" : server.Host;
            return server.IsDefaultPort ? host : host + ":" + server.Port;
        }

        private static string CreateWebSocketKey()
        {
            var value = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(value);
            return Convert.ToBase64String(value);
        }

        private static bool AcceptAnyCertificate(
            object sender,
            X509Certificate certificate,
            X509Chain chain,
            SslPolicyErrors errors)
        {
            return true;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;
            stream.Dispose();
            tcpClient.Dispose();
            writeLock.Dispose();
            random.Dispose();
        }

        private sealed class Frame
        {
            internal Frame(byte opcode, byte[] payload)
            {
                Opcode = opcode;
                Payload = payload;
            }

            internal byte Opcode { get; }
            internal byte[] Payload { get; }
        }

        private sealed class HttpUpgradeResponse
        {
            internal HttpUpgradeResponse(int statusCode, Dictionary<string, string> headers)
            {
                StatusCode = statusCode;
                Headers = headers;
            }

            internal int StatusCode { get; }
            internal Dictionary<string, string> Headers { get; }
        }
    }
}
