using DotNetty.Buffers;
using DotNetty.Transport.Channels;
using Microsoft.Extensions.Logging;
using System;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;

namespace WSTunnel
{
    /// <summary>
    /// Client
    /// </summary>
    public class TunnelHandler : SimpleChannelInboundHandler<IByteBuffer>
    {
        private IChannelHandlerContext? ctx = null;
        private readonly IServiceProvider serviceProvider;
        private readonly ILogger<TunnelHandler> log;
        private WebSocket? webSocket;
        private TunnelParam? param;
        private CancellationTokenSource? cts;
        private CancellationToken cancellationToken = CancellationToken.None;

        /// <summary>
        ///
        /// </summary>
        /// <param name="serviceProvider"></param>
        /// <param name="clientSettings"></param>
        /// <param name="storageService"></param>
        /// <param name="log"></param>
        public TunnelHandler(IServiceProvider serviceProvider, ILogger<TunnelHandler> log)
        {
            this.serviceProvider = serviceProvider;
            this.log = log;
        }

        /// <summary>
        ///
        /// </summary>
        /// <param name="ctx"></param>
        public override void ChannelReadComplete(IChannelHandlerContext ctx)
            => ctx.Flush();

        /// <summary>
        ///
        /// </summary>
        /// <param name="ctx"></param>
        /// <param name="exception"></param>
        public override void ExceptionCaught(IChannelHandlerContext ctx, Exception exception)
        {
            log.LogError($"{ctx.Channel.Id} {exception}");
            ctx.CloseAsync();
            cts?.Cancel();
        }

        /// <summary>
        /// Channel activated
        /// </summary>
        /// <param name="context"></param>
        public override void ChannelActive(IChannelHandlerContext context)
        {
            ctx = context;
            base.ChannelActive(context);
        }

        /// <summary>
        /// Channel closed
        /// </summary>
        /// <param name="context"></param>
        public override void ChannelInactive(IChannelHandlerContext context)
        {
            cts?.Cancel();
            cts = null;
            base.ChannelInactive(context);
            this.ctx = null;
            webSocket = null;
        }

        protected override void ChannelRead0(IChannelHandlerContext ctx, IByteBuffer msg)
        {
            //Initialization is incomplete
            if (webSocket == null || param == null)
            {
                ctx.CloseAsync();
                return;
            }
            if (msg.ReadableBytes == 0)
                return;
            var len = msg.ReadableBytes;
            var bytes = new byte[len];
            msg.ReadBytes(bytes, 0, len);
            var ee = param.Encrypt(bytes, 0, bytes.Length)
                ?? throw new InvalidOperationException("Encryption service is not initialized.");
            var task = webSocket.SendAsync(new ArraySegment<byte>(ee), WebSocketMessageType.Binary, true, cancellationToken);
            task.ConfigureAwait(false).GetAwaiter().GetResult();
            //Console.WriteLine($"======================= SendAsync: {msg.ReaderIndex} {len}\n{Encoding.UTF8.GetString(bytes)}");
        }

        /// <summary>
        /// Starts handling
        /// </summary>
        /// <param name="webSocket"></param>
        /// <param name="param"></param>
        /// <returns></returns>
        public async Task Handle(WebSocket webSocket, TunnelParam param)
        {
            var channelContext = ctx ?? throw new InvalidOperationException("TCP channel is not active.");
            this.webSocket = webSocket;
            this.param = param;
            param.InitializeEncryptionService();

            cts = new CancellationTokenSource();
            cancellationToken = cts.Token;

            var buffer = new byte[1024 * 1024];
            var receiveResult = await webSocket.ReceiveAsync(
                new ArraySegment<byte>(buffer), cancellationToken);

            while (!(cancellationToken.IsCancellationRequested || receiveResult.CloseStatus.HasValue))
            {
                if (receiveResult.Count > 0)
                {
                    //Decrypt
                    var dd = param.Decrypt(buffer, 0, receiveResult.Count)
                        ?? throw new InvalidOperationException("Encryption service is not initialized.");
                    var bfw = Unpooled.Buffer();
                    bfw.WriteBytes(dd, 0, dd.Length);
                    await channelContext.WriteAndFlushAsync(bfw);
                    //Console.WriteLine($"======================= ReceiveAsync: {dd.Length}: \n{Encoding.UTF8.GetString(buffer, 0, receiveResult.Count)}");
                }

                receiveResult = await webSocket.ReceiveAsync(
                    new ArraySegment<byte>(buffer), cancellationToken);
            }

            if (webSocket != null && webSocket.CloseStatus == null)
                await webSocket.CloseOutputAsync(
                     WebSocketCloseStatus.NormalClosure,
                    receiveResult.CloseStatusDescription,
                    CancellationToken.None);
            param.DestroyEncryptionService();
        }
    }
}