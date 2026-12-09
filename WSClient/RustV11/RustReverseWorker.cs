using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace WSClient.RustV11
{
    internal sealed class RustReverseWorker
    {
        private readonly Uri server;
        private readonly IPEndPoint remoteBind;
        private readonly string pathPrefix;
        private readonly bool verifyCertificate;
        private readonly bool maskFrames;

        internal RustReverseWorker(Uri server, IPEndPoint remoteBind, string pathPrefix, bool verifyCertificate, bool maskFrames = false)
        {
            this.server = server;
            this.remoteBind = remoteBind;
            this.pathPrefix = pathPrefix;
            this.verifyCertificate = verifyCertificate;
            this.maskFrames = maskFrames;
        }

        internal async Task RunAsync(CancellationToken stoppingToken)
        {
            var active = new List<Task>();
            var retryDelay = TimeSpan.FromSeconds(1);
            var maximumDelay = TimeSpan.FromSeconds(30);

            while (!stoppingToken.IsCancellationRequested)
            {
                RustWebSocket? webSocket = null;
                try
                {
                    Console.WriteLine($"Rust v11 reverse SOCKS5: requesting {remoteBind} on {server}");
                    var bind = new RustTunnelInfo(
                        RustTunnelKind.ReverseSocks5,
                        remoteBind.Address.ToString(),
                        remoteBind.Port);
                    webSocket = await ConnectWithIdleTimeoutAsync(bind, stoppingToken).ConfigureAwait(false);
                    retryDelay = TimeSpan.FromSeconds(1);

                    if (!webSocket.ResponseHeaders.TryGetValue("Cookie", out var cookie) || string.IsNullOrWhiteSpace(cookie))
                        throw new InvalidOperationException("Rust reverse response did not include the target Cookie header.");
                    if (cookie.StartsWith(RustV11Protocol.JwtHeaderPrefix, StringComparison.Ordinal))
                        cookie = cookie.Substring(RustV11Protocol.JwtHeaderPrefix.Length);

                    var target = RustV11Protocol.ParseToken(cookie);
                    if (target.Kind != RustTunnelKind.Tcp)
                        throw new InvalidOperationException("Rust reverse SOCKS5 response target was not TCP.");

                    // Start the next pending request immediately. A slow target must not block new sessions.
                    active.Add(RunReverseSessionAsync(webSocket, target, stoppingToken));
                    active.RemoveAll(task => task.IsCompleted);
                    webSocket = null;
                }
                catch (TimeoutException)
                {
                    // Rust uses a 30-second wait for a new reverse visitor. Idle timeout is normal.
                    webSocket?.Dispose();
                    retryDelay = TimeSpan.FromSeconds(1);
                    continue;
                }
                catch (Exception ex)
                {
                    webSocket?.Dispose();
                    if (stoppingToken.IsCancellationRequested)
                        break;

                    Console.WriteLine($"Rust v11 reverse tunnel retry in {retryDelay.TotalSeconds:0}s: {ex.Message}");
                    try
                    {
                        await Task.Delay(retryDelay, stoppingToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                    {
                        break;
                    }
                    retryDelay = TimeSpan.FromSeconds(Math.Min(maximumDelay.TotalSeconds, retryDelay.TotalSeconds * 2));
                }
            }

            await Task.WhenAll(active).ConfigureAwait(false);
        }

        private async Task<RustWebSocket> ConnectWithIdleTimeoutAsync(
            RustTunnelInfo bind,
            CancellationToken stoppingToken)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
            {
                timeout.CancelAfter(TimeSpan.FromSeconds(30));
                try
                {
                    return await RustWebSocket.ConnectAsync(
                        server, pathPrefix, bind, verifyCertificate, maskFrames, timeout.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (timeout.IsCancellationRequested && !stoppingToken.IsCancellationRequested)
                {
                    throw new TimeoutException("Timed out waiting for a Rust reverse visitor.", ex);
                }
            }
        }

        private async Task RunReverseSessionAsync(
            RustWebSocket webSocket,
            RustTunnelInfo target,
            CancellationToken stoppingToken)
        {
            using (webSocket)
            {
                TcpClient? targetClient = null;
                try
                {
                    using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken))
                    {
                        connectTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                        targetClient = await RustRelay.ConnectTcpAsync(target.Host, target.Port, connectTimeout.Token).ConfigureAwait(false);
                    }

                    Console.WriteLine($"Rust v11 reverse connection: EC2 {remoteBind} --> local network {target.Host}:{target.Port}");
                    await RustRelay.RunAsync(targetClient, webSocket, stoppingToken).ConfigureAwait(false);
                    targetClient = null;
                }
                catch (Exception ex)
                {
                    targetClient?.Dispose();
                    if (!stoppingToken.IsCancellationRequested)
                        Console.WriteLine($"Rust v11 reverse target {target.Host}:{target.Port} failed: {ex.Message}");
                }
            }
        }
    }
}
