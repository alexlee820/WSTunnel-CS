using System;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace WSClient.RustV11
{
    internal static class RustRelay
    {
        internal static async Task<TcpClient> ConnectTcpAsync(string host, int port, CancellationToken cancellationToken)
        {
            var client = new TcpClient();
            using (cancellationToken.Register(() =>
            {
                try { client.Dispose(); } catch { }
            }))
            {
                try
                {
                    client.NoDelay = true;
                    await client.ConnectAsync(host, port).ConfigureAwait(false);
                    return client;
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
            }
        }

        internal static async Task RunAsync(
            TcpClient tcpClient,
            RustWebSocket webSocket,
            CancellationToken cancellationToken)
        {
            using (tcpClient)
            using (webSocket)
            using (var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                var stream = tcpClient.GetStream();
                var upload = CopyTcpToWebSocketAsync(stream, webSocket, linked.Token);
                var download = CopyWebSocketToTcpAsync(webSocket, stream, linked.Token);
                var cancelled = Task.Delay(Timeout.Infinite, linked.Token);

                Exception? error = null;
                try
                {
                    var completed = await Task.WhenAny(upload, download, cancelled).ConfigureAwait(false);
                    if (completed != cancelled)
                        await completed.ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    error = ex;
                }
                finally
                {
                    linked.Cancel();
                    webSocket.Dispose();
                    tcpClient.Dispose();
                }

                try { await Task.WhenAll(upload, download).ConfigureAwait(false); } catch { }
                if (error != null && !cancellationToken.IsCancellationRequested && !IsExpectedClose(error))
                    throw error;
            }
        }

        private static async Task CopyTcpToWebSocketAsync(
            NetworkStream source,
            RustWebSocket destination,
            CancellationToken cancellationToken)
        {
            var buffer = new byte[64 * 1024];
            while (true)
            {
                var read = await source.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    await destination.CloseAsync(cancellationToken).ConfigureAwait(false);
                    return;
                }
                await destination.SendAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
            }
        }

        private static async Task CopyWebSocketToTcpAsync(
            RustWebSocket source,
            NetworkStream destination,
            CancellationToken cancellationToken)
        {
            var buffer = new byte[64 * 1024];
            while (true)
            {
                var read = await source.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    return;
                await destination.WriteAsync(buffer, 0, read, cancellationToken).ConfigureAwait(false);
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        private static bool IsExpectedClose(Exception error)
        {
            return error is SocketException || error is ObjectDisposedException || error is OperationCanceledException ||
                error is IOException && !(error is InvalidDataException) ||
                error is InvalidOperationException && error.Message == "WebSocket is closed.";
        }
    }
}
