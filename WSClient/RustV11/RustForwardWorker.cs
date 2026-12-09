using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using WSTunnel;

namespace WSClient.RustV11
{
    internal sealed class RustForwardWorker
    {
        private readonly Uri server;
        private readonly TunnelParam tunnel;
        private readonly string pathPrefix;
        private readonly bool verifyCertificate;
        private readonly bool maskFrames;

        internal RustForwardWorker(Uri server, TunnelParam tunnel, string pathPrefix, bool verifyCertificate, bool maskFrames = false)
        {
            this.server = server;
            this.tunnel = tunnel;
            this.pathPrefix = pathPrefix;
            this.verifyCertificate = verifyCertificate;
            this.maskFrames = maskFrames;
        }

        internal async Task RunAsync(CancellationToken stoppingToken)
        {
            var listener = new TcpListener(new IPEndPoint(tunnel.bind_host, tunnel.bind_port));
            var active = new List<Task>();
            using var workerCancellation = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            try
            {
                listener.Start();
                Console.WriteLine($"Rust v11 tunnel: {listener.LocalEndpoint} --> {tunnel.host}:{tunnel.port} via {server}");
                using (stoppingToken.Register(listener.Stop))
                {
                    while (!stoppingToken.IsCancellationRequested)
                    {
                        TcpClient client;
                        try
                        {
                            client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                        }
                        catch (Exception ex) when (stoppingToken.IsCancellationRequested &&
                            (ex is SocketException || ex is ObjectDisposedException || ex is InvalidOperationException))
                        {
                            break;
                        }

                        active.Add(HandleClientAsync(client, workerCancellation.Token));
                        active.RemoveAll(task => task.IsCompleted);
                    }
                }
            }
            finally
            {
                workerCancellation.Cancel();
                listener.Stop();
                await Task.WhenAll(active).ConfigureAwait(false);
            }
        }

        private async Task HandleClientAsync(TcpClient client, CancellationToken stoppingToken)
        {
            RustWebSocket? webSocket = null;
            try
            {
                var remote = new RustTunnelInfo(RustTunnelKind.Tcp, tunnel.host, tunnel.port);
                webSocket = await RustWebSocket.ConnectAsync(
                    server, pathPrefix, remote, verifyCertificate, maskFrames, stoppingToken).ConfigureAwait(false);
                await RustRelay.RunAsync(client, webSocket, stoppingToken).ConfigureAwait(false);
                webSocket = null;
            }
            catch (Exception ex)
            {
                client.Dispose();
                webSocket?.Dispose();
                if (!stoppingToken.IsCancellationRequested)
                    Console.WriteLine($"Rust v11 connection to {tunnel.host}:{tunnel.port} failed: {ex.Message}");
            }
        }
    }
}
