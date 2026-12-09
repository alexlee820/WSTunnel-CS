using Microsoft.Extensions.DependencyInjection;
using System;
using System.Linq;
using System.Threading.Tasks;

namespace WSTunnel
{
    /// <summary>
    /// Extensions
    /// </summary>
    public static class WSTunnelExtensions
    {
        /// <summary>
        /// Registers WSTunnel
        /// </summary>
        /// <param name="services">Service collection</param>
        /// <returns></returns>
        public static IServiceCollection AddWSTunnel(this IServiceCollection services)
        {
            services.AddSingleton<TunnelService>();
            services.AddTransient<TunnelHandler>();
            return services;
        }
    }
}