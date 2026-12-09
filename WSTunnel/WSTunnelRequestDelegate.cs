using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Net.WebSockets;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using System.Web.WebSockets;

namespace WSTunnel
{
    /// <summary>
    /// ASP.NET 4.8 WebSocket request handler.
    /// </summary>
    public class WSTunnelRequestDelegate : HttpTaskAsyncHandler
    {
        private static IServiceProvider serviceProvider = CreateDefaultServiceProvider();

        /// <summary>
        /// Dependency injection container used by the application. It can be replaced in Application_Start in Global.asax.
        /// </summary>
        public static IServiceProvider ServiceProvider
        {
            get => serviceProvider;
            set => serviceProvider = value ?? throw new ArgumentNullException(nameof(value));
        }

        /// <inheritdoc />
        public override Task ProcessRequestAsync(HttpContext context)
        {
            return Request(context);
        }

        /// <summary>
        /// Handles WebSocket requests for classic ASP.NET.
        /// </summary>
        public static Task Request(HttpContext context)
        {
            if (context == null)
                throw new ArgumentNullException(nameof(context));

            if (!context.IsWebSocketRequest)
            {
                context.Response.StatusCode = 400;
                return Task.CompletedTask;
            }

            var accessToken = context.Request.Headers["Authorization"];
            if (string.IsNullOrEmpty(accessToken))
            {
                context.Response.StatusCode = 401;
                return Task.CompletedTask;
            }

            TunnelParam? param = null;
            try
            {
                param = TunnelParam.ParseAccessToken(accessToken);
            }
            catch { }

            if (param == null || Math.Abs((DateTime.Now - param.time).TotalSeconds) > 120)
            {
                context.Response.StatusCode = 400;
                return Task.CompletedTask;
            }

            var tunnelService = ServiceProvider.GetRequiredService<TunnelService>();
            context.AcceptWebSocketRequest(socketContext =>
                HandleWebSocket(socketContext.WebSocket, tunnelService, param));

            // The callback Task returned by AcceptWebSocketRequest keeps the WebSocket request alive.
            return Task.CompletedTask;
        }

        private static async Task HandleWebSocket(
            WebSocket webSocket,
            TunnelService tunnelService,
            TunnelParam param)
        {
            using (webSocket)
            {
                var result = await tunnelService.Handle(webSocket, param).ConfigureAwait(false);
                if (webSocket.State == WebSocketState.Open && webSocket.CloseStatus == null)
                {
                    await webSocket.CloseOutputAsync(
                        result ? WebSocketCloseStatus.NormalClosure : WebSocketCloseStatus.InternalServerError,
                        null,
                        CancellationToken.None).ConfigureAwait(false);
                }
            }
        }

        private static IServiceProvider CreateDefaultServiceProvider()
        {
            var services = new ServiceCollection();
            services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
            services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
            services.AddWSTunnel();
            return services.BuildServiceProvider();
        }
    }

    /// <summary>
    /// Short handler name used in Web.config.
    /// </summary>
    public sealed class WSTunnelHttpHandler : WSTunnelRequestDelegate
    {
    }
}
