using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using WSClient.RustV11;
using WSTunnel;

namespace WSClient.Tests
{
    internal static class Program
    {
        private static async Task<int> Main()
        {
            try
            {
                Run("Forward JWT", TestForwardJwt);
                Run("Reverse SOCKS5 JWT", TestReverseJwt);
                Run("Base64url", TestBase64Url);
                Run("Events path", TestEventsPath);
                Run("Argument logging", TestArgumentLogging);
                Run("IPv6 target", TestIPv6Target);
                await RunAsync("WebSocket handshake and frames", TestWebSocket).ConfigureAwait(false);
                await RunAsync("Worker cancellation", TestWorkerCancellation).ConfigureAwait(false);
                Console.WriteLine("ALL_TESTS_PASSED");
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex);
                return 1;
            }
        }

        private static void TestForwardJwt()
        {
            var key = Encoding.ASCII.GetBytes("0123456789abcdef0123456789abcdef");
            var id = "00000000-0000-0000-0000-000000000001";
            var token = RustV11Protocol.CreateToken(
                new RustTunnelInfo(RustTunnelKind.Tcp, "example.com", 443, id), key);
            var parts = token.Split('.');
            Equal(3, parts.Length, "JWT segments");
            Equal("{\"typ\":\"JWT\",\"alg\":\"HS256\"}", Encoding.UTF8.GetString(RustV11Protocol.Base64UrlDecode(parts[0])));

            using (var document = JsonDocument.Parse(RustV11Protocol.Base64UrlDecode(parts[1])))
            {
                var root = document.RootElement;
                Equal(id, root.GetProperty("id").GetString());
                Equal("example.com", root.GetProperty("r").GetString());
                Equal(443, root.GetProperty("rp").GetInt32());
                Equal(false, root.GetProperty("p").GetProperty("Tcp").GetProperty("proxy_protocol").GetBoolean());
            }

            using (var hmac = new HMACSHA256(key))
            {
                var expected = RustV11Protocol.Base64UrlEncode(
                    hmac.ComputeHash(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1])));
                Equal(expected, parts[2], "HS256 signature");
            }

            var parsed = RustV11Protocol.ParseToken(token);
            Equal(RustTunnelKind.Tcp, parsed.Kind);
            Equal("example.com", parsed.Host);
            Equal(443, parsed.Port);
            Equal(id, parsed.Id);
        }

        private static void TestReverseJwt()
        {
            var token = RustV11Protocol.CreateToken(new RustTunnelInfo(
                RustTunnelKind.ReverseSocks5, "127.0.0.1", 1080,
                "00000000-0000-0000-0000-000000000002"));
            using (var document = JsonDocument.Parse(RustV11Protocol.Base64UrlDecode(token.Split('.')[1])))
            {
                var reverse = document.RootElement.GetProperty("p").GetProperty("ReverseSocks5");
                Equal(JsonValueKind.Null, reverse.GetProperty("timeout").ValueKind);
                Equal(JsonValueKind.Null, reverse.GetProperty("credentials").ValueKind);
                Equal("127.0.0.1", document.RootElement.GetProperty("r").GetString());
                Equal(1080, document.RootElement.GetProperty("rp").GetInt32());
            }
        }

        private static void TestBase64Url()
        {
            for (var length = 0; length < 256; length++)
            {
                var bytes = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
                var encoded = RustV11Protocol.Base64UrlEncode(bytes);
                Assert(!encoded.Contains("=") && !encoded.Contains("+") && !encoded.Contains("/"), "Not base64url");
                Assert(bytes.SequenceEqual(RustV11Protocol.Base64UrlDecode(encoded)), "Base64url round-trip failed at " + length);
            }
        }

        private static void TestEventsPath()
        {
            Equal("/v1/events", RustV11Protocol.EventsPath(null!));
            Equal("/v1/events", RustV11Protocol.EventsPath(""));
            Equal("/custom/events", RustV11Protocol.EventsPath("/custom/"));
            AssertThrows<ArgumentException>(() => RustV11Protocol.EventsPath("bad\r\npath"));
            AssertThrows<ArgumentException>(() => RustV11Protocol.EventsPath("bad?query"));
            AssertThrows<ArgumentException>(() => RustV11Protocol.EventsPath("foo/bar"));
            AssertThrows<ArgumentException>(() => RustV11Protocol.EventsPath("s\u00E9cret"));
        }

        private static void TestArgumentLogging()
        {
            var original = Console.Out;
            using (var output = new StringWriter())
            {
                try
                {
                    Console.SetOut(output);
                    WSClient.Program.PrintArguments(new[]
                    {
                        "--server", "wss://localhost:8443",
                        "--key", "secret-key",
                        "--path-prefix=secret-prefix",
                        "--reverse-socks", "127.0.0.1:1080",
                        "--tunnel", "value with spaces"
                    });
                }
                finally
                {
                    Console.SetOut(original);
                }

                var text = output.ToString();
                Assert(text.Contains("--key ***"), "Key value was not redacted");
                Assert(text.Contains("--path-prefix=secret-prefix"), "Path prefix should be printed without masking");
                Assert(text.Contains("--server wss://localhost:8443"), "Server argument was not logged");
                Assert(text.Contains("\"value with spaces\""), "Argument with spaces was not quoted");
                Assert(!text.Contains("secret-key"), "Sensitive key argument leaked");
            }
        }

        private static void TestIPv6Target()
        {
            var token = RustV11Protocol.CreateToken(new RustTunnelInfo(RustTunnelKind.Tcp, "::1", 443));
            var parsed = RustV11Protocol.ParseToken(token);
            Equal("::1", parsed.Host);
            var bracketed = RustV11Protocol.CreateToken(new RustTunnelInfo(RustTunnelKind.Tcp, "[::1]", 443));
            Equal("::1", RustV11Protocol.ParseToken(bracketed).Host);
        }

        private static async Task TestWebSocket()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var cookieToken = RustV11Protocol.CreateToken(new RustTunnelInfo(RustTunnelKind.Tcp, "127.0.0.1", 8080));
            var largePayload = Enumerable.Range(0, 70000).Select(i => (byte)(i % 251)).ToArray();

            var server = Task.Run(async () =>
            {
                using (var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false))
                {
                    var stream = client.GetStream();
                    var request = await ReadHeadersAsync(stream).ConfigureAwait(false);
                    Assert(request.StartsWith("GET /unit-test/events HTTP/1.1\r\n", StringComparison.Ordinal), "Wrong events path");
                    var protocolHeader = HeaderValue(request, "Sec-WebSocket-Protocol");
                    Assert(protocolHeader.StartsWith("v1, authorization.bearer.", StringComparison.Ordinal), "Missing Rust subprotocol JWT");
                    var requestToken = protocolHeader.Substring("v1, authorization.bearer.".Length);
                    var requestInfo = RustV11Protocol.ParseToken(requestToken);
                    Equal(RustTunnelKind.Tcp, requestInfo.Kind);
                    Equal("example.com", requestInfo.Host);
                    Equal(443, requestInfo.Port);
                    var key = HeaderValue(request, "Sec-WebSocket-Key");
                    string accept;
                    using (var sha1 = SHA1.Create())
                        accept = Convert.ToBase64String(sha1.ComputeHash(Encoding.ASCII.GetBytes(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
                    var response =
                        "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        "Sec-WebSocket-Accept: " + accept + "\r\n" +
                        "Sec-WebSocket-Protocol: v1\r\n" +
                        "Cookie: " + cookieToken + "\r\n\r\n";
                    await WriteAsync(stream, Encoding.ASCII.GetBytes(response)).ConfigureAwait(false);
                    await WriteServerFrameAsync(stream, 0x9, Encoding.ASCII.GetBytes("ping")).ConfigureAwait(false);
                    await WriteServerFrameAsync(stream, 0x2, largePayload).ConfigureAwait(false);

                    var pong = await ReadClientFrameAsync(stream).ConfigureAwait(false);
                    Equal(0xA, pong.Opcode, "Pong opcode");
                    Equal("ping", Encoding.ASCII.GetString(pong.Payload), "Pong payload");

                    var message = await ReadClientFrameAsync(stream).ConfigureAwait(false);
                    Equal(0x2, message.Opcode, "Binary opcode");
                    Assert(message.Masked, "Client frame should be masked when enabled");
                    Assert(message.Payload.SequenceEqual(Encoding.ASCII.GetBytes("client-payload")), "Masked client payload mismatch");

                    await WriteServerFrameAsync(stream, 0x8, Array.Empty<byte>()).ConfigureAwait(false);
                    var close = await ReadClientFrameAsync(stream).ConfigureAwait(false);
                    Equal(0x8, close.Opcode, "Close opcode");
                }
            });

            try
            {
                var connect = RustWebSocket.ConnectAsync(
                    new Uri("ws://127.0.0.1:" + port), "unit-test",
                    new RustTunnelInfo(RustTunnelKind.Tcp, "example.com", 443),
                    false, true, CancellationToken.None);
                var completed = await Task.WhenAny(connect, Task.Delay(15000)).ConfigureAwait(false);
                Assert(completed == connect, "WebSocket test timed out during handshake");
                using (var webSocket = await connect.ConfigureAwait(false))
                {
                    Assert(webSocket.ResponseHeaders.TryGetValue("Cookie", out var cookie), "Missing response Cookie");
                    Equal(cookieToken, cookie);
                    Equal("127.0.0.1", RustV11Protocol.ParseToken(cookie!).Host);

                    var received = new MemoryStream();
                    var buffer = new byte[1024];
                    while (received.Length < largePayload.Length)
                    {
                        var read = await webSocket.ReadAsync(buffer, 0, buffer.Length, CancellationToken.None).ConfigureAwait(false);
                        Assert(read > 0, "WebSocket closed before large payload was received");
                        received.Write(buffer, 0, read);
                    }
                    Assert(received.ToArray().SequenceEqual(largePayload), "Large WebSocket payload mismatch");

                    var outgoing = Encoding.ASCII.GetBytes("client-payload");
                    await webSocket.SendAsync(outgoing, 0, outgoing.Length, CancellationToken.None).ConfigureAwait(false);
                    Equal(0, await webSocket.ReadAsync(buffer, 0, buffer.Length, CancellationToken.None).ConfigureAwait(false), "Close should return EOF");
                }
                await Task.WhenAny(server, Task.Delay(15000)).ConfigureAwait(false);
                Assert(server.IsCompleted, "Raw server did not finish");
                await server.ConfigureAwait(false);
            }
            finally
            {
                listener.Stop();
                if (server.IsFaulted)
                    await server.ConfigureAwait(false);
            }
        }

        private static async Task TestWorkerCancellation()
        {
            var tunnel = new TunnelParam
            {
                bind_host = IPAddress.Loopback,
                bind_port = 0,
                host = "127.0.0.1",
                port = 1
            };
            using (var cancellation = new CancellationTokenSource())
            {
                var worker = new RustForwardWorker(new Uri("ws://127.0.0.1:1"), tunnel, "v1", false);
                var running = worker.RunAsync(cancellation.Token);
                cancellation.CancelAfter(250);
                var completed = await Task.WhenAny(running, Task.Delay(5000)).ConfigureAwait(false);
                Assert(completed == running, "Forward worker did not cancel");
                await running.ConfigureAwait(false);
            }

            using (var cancellation = new CancellationTokenSource())
            {
                var worker = new RustReverseWorker(
                    new Uri("ws://127.0.0.1:1"), new IPEndPoint(IPAddress.Loopback, 1080), "v1", false);
                var running = worker.RunAsync(cancellation.Token);
                cancellation.CancelAfter(250);
                var completed = await Task.WhenAny(running, Task.Delay(5000)).ConfigureAwait(false);
                Assert(completed == running, "Reverse worker did not cancel");
                await running.ConfigureAwait(false);
            }
        }

        private static async Task<string> ReadHeadersAsync(NetworkStream stream)
        {
            var bytes = new List<byte>();
            var buffer = new byte[1];
            while (bytes.Count < 65536)
            {
                var read = await stream.ReadAsync(buffer, 0, 1).ConfigureAwait(false);
                Assert(read == 1, "Unexpected EOF in HTTP headers");
                bytes.Add(buffer[0]);
                var count = bytes.Count;
                if (count >= 4 && bytes[count - 4] == 13 && bytes[count - 3] == 10 && bytes[count - 2] == 13 && bytes[count - 1] == 10)
                    return Encoding.ASCII.GetString(bytes.ToArray());
            }
            throw new InvalidDataException("HTTP headers too large");
        }

        private static string HeaderValue(string request, string name)
        {
            var prefix = name + ": ";
            var line = request.Split(new[] { "\r\n" }, StringSplitOptions.None)
                .SingleOrDefault(value => value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
            Assert(line != null, "Missing header " + name);
            return line!.Substring(prefix.Length);
        }

        private static Task WriteServerFrameAsync(NetworkStream stream, byte opcode, byte[] payload)
        {
            using (var frame = new MemoryStream())
            {
                frame.WriteByte((byte)(0x80 | opcode));
                if (payload.Length <= 125)
                {
                    frame.WriteByte((byte)payload.Length);
                }
                else if (payload.Length <= ushort.MaxValue)
                {
                    frame.WriteByte(126);
                    frame.WriteByte((byte)(payload.Length >> 8));
                    frame.WriteByte((byte)payload.Length);
                }
                else
                {
                    frame.WriteByte(127);
                    for (var i = 7; i >= 0; i--)
                        frame.WriteByte((byte)((long)payload.Length >> (i * 8)));
                }
                frame.Write(payload, 0, payload.Length);
                return WriteAsync(stream, frame.ToArray());
            }
        }

        private static async Task<ClientFrame> ReadClientFrameAsync(NetworkStream stream)
        {
            var first = await ReadExactAsync(stream, 2).ConfigureAwait(false);
            long length = first[1] & 0x7F;
            if (length == 126)
            {
                var extended = await ReadExactAsync(stream, 2).ConfigureAwait(false);
                length = (extended[0] << 8) | extended[1];
            }
            else if (length == 127)
            {
                var extended = await ReadExactAsync(stream, 8).ConfigureAwait(false);
                length = 0;
                foreach (var value in extended)
                    length = (length << 8) | value;
            }
            var masked = (first[1] & 0x80) != 0;
            var mask = masked ? await ReadExactAsync(stream, 4).ConfigureAwait(false) : null;
            var payload = await ReadExactAsync(stream, (int)length).ConfigureAwait(false);
            if (masked)
            {
                for (var i = 0; i < payload.Length; i++)
                    payload[i] ^= mask![i % 4];
            }
            return new ClientFrame((byte)(first[0] & 0x0F), masked, payload);
        }

        private static async Task<byte[]> ReadExactAsync(NetworkStream stream, int count)
        {
            var result = new byte[count];
            var offset = 0;
            while (offset < count)
            {
                var read = await stream.ReadAsync(result, offset, count - offset).ConfigureAwait(false);
                Assert(read > 0, "Unexpected EOF in WebSocket frame");
                offset += read;
            }
            return result;
        }

        private static Task WriteAsync(NetworkStream stream, byte[] bytes)
        {
            return stream.WriteAsync(bytes, 0, bytes.Length);
        }

        private static void Run(string name, Action test)
        {
            test();
            Console.WriteLine("PASS: " + name);
        }

        private static async Task RunAsync(string name, Func<Task> test)
        {
            await test().ConfigureAwait(false);
            Console.WriteLine("PASS: " + name);
        }

        private static void Assert(bool condition, string message)
        {
            if (!condition)
                throw new InvalidOperationException(message);
        }

        private static void Equal<T>(T expected, T actual, string? message = null)
        {
            if (!EqualityComparer<T>.Default.Equals(expected, actual))
                throw new InvalidOperationException((message == null ? "" : message + ": ") + $"Expected {expected}, got {actual}");
        }

        private static void AssertThrows<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new InvalidOperationException("Expected exception " + typeof(T).Name);
        }

        private sealed class ClientFrame
        {
            internal ClientFrame(byte opcode, bool masked, byte[] payload)
            {
                Opcode = opcode;
                Masked = masked;
                Payload = payload;
            }

            internal byte Opcode { get; }
            internal bool Masked { get; }
            internal byte[] Payload { get; }
        }
    }
}
