using DotNetty.Buffers;
using DotNetty.Transport.Channels;
using System;
using System.Net.WebSockets;
using System.Threading.Tasks;

namespace WSTunnel
{
    /// <summary>
    /// Handles packets for a legacy C# tunnel connection.
    /// </summary>
    public class TunnelHandler : SimpleChannelInboundHandler<IByteBuffer>
    {
        private IChannelHandlerContext? ctx = null;
        private TunnelParam param;
        private ClientWebSocket? client;

        public TunnelHandler(TunnelParam param)
        {
            this.param = param;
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
            Console.WriteLine($"{ctx.Channel.Id} {exception?.ToString()}");
            ctx.CloseAsync();
        }

        /// <summary>
        /// Called when the channel becomes active.
        /// </summary>
        /// <param name="context"></param>
        public override void ChannelActive(IChannelHandlerContext context)
        {
            ctx = context;
            base.ChannelActive(context);
            Console.WriteLine($"New Connection: {ctx.Channel.Id} {context.Channel.RemoteAddress} --> {param.host}:{param.port}");
            client = new ClientWebSocket();
            param.time = DateTime.Now;
            var token = param.ToAccessToken();
            client.Options.SetRequestHeader("Authorization", token);
            client.ConnectAsync(TunnelParam.server, default)
                 .ConfigureAwait(false).GetAwaiter().GetResult();
            var task = Task.Run(ConnectAsync);
        }

        private async Task ConnectAsync()
        {
            var channelContext = ctx ?? throw new InvalidOperationException("TCP channel is not active.");
            var buffer = new byte[1024 * 1024];

            while (client?.State == WebSocketState.Open)
            {
                var receiveResult = await client.ReceiveAsync(
                    new ArraySegment<byte>(buffer), default);

                if (receiveResult.Count > 0)
                {
                    var bfw = Unpooled.Buffer();
                    // Decrypt the payload.
                    var dd = param.Decrypt(buffer, 0, receiveResult.Count)
                        ?? throw new InvalidOperationException("Encryption service is not initialized.");
                    bfw.WriteBytes(dd, 0, dd.Length);
                    await channelContext.WriteAndFlushAsync(bfw);
                    //Console.WriteLine($"======================= ReceiveAsync {receiveResult.Count}: \n{BitConverter.ToString(buffer, 0, receiveResult.Count).Replace('-', ' ')}");
                }
            }
            Console.WriteLine($"Connection Close: {ctx?.Channel.Id} {ctx?.Channel.RemoteAddress} --> {param.host}:{param.port}");

            client?.Dispose();
            client = null;
            ctx?.CloseAsync();
        }

        /// <summary>
        /// Called when the channel closes.
        /// </summary>
        /// <param name="context"></param>
        public override void ChannelInactive(IChannelHandlerContext context)
        {
            if (client != null)
            {
                client?.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, default);
                client?.Dispose();
                client = null;
            }
            base.ChannelInactive(context);
            Console.WriteLine($"Connection Inactive: {context?.Channel.Id} {context?.Channel.RemoteAddress} --> {param.host}:{param.port}");
            this.ctx = null;
        }

        /// <summary>
        /// Called when a packet is received.
        /// </summary>
        /// <param name="ctx">Channel context</param>
        /// <param name="msg">Message buffer</param>
        protected override void ChannelRead0(IChannelHandlerContext ctx, IByteBuffer msg)
        {
            this.ctx = ctx;

            if (client?.State != WebSocketState.Open)
            {
                Console.WriteLine($"Connection Error: {ctx?.Channel.Id} {ctx?.Channel.RemoteAddress} --> {param.host}:{param.port}");
                return;
            }

            var len = msg.ReadableBytes;
            var bytes = new byte[len];
            msg.ReadBytes(bytes, 0, len);
            var ee = param.Encrypt(bytes, 0, bytes.Length)
                ?? throw new InvalidOperationException("Encryption service is not initialized.");
            var task = client.SendAsync(new ArraySegment<byte>(ee), WebSocketMessageType.Binary, true, default);
            task.ConfigureAwait(false).GetAwaiter().GetResult();
            //Console.WriteLine($"======================= SendAsync {msg.ReaderIndex} {len}: \n{BitConverter.ToString(bytes).Replace('-', ' ')}");
        }
    }
}
