using System;
using System.Collections.Generic;
using System.CommandLine;
using System.CommandLine.Builder;
using System.CommandLine.Invocation;
using System.CommandLine.Parsing;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using WSClient.RustV11;
using WSTunnel;

namespace WSClient
{
    internal class Program
    {
        private static async Task<int> Main(string[] args)
        {
            PrintArguments(args);

            var serverOption = new Option<string>("--server", "Target WebSocket server address.\nExample: wss://myserver.com/ws/mqtt") { IsRequired = true, Arity = ArgumentArity.ExactlyOne };
            serverOption.AddAlias("-s");
            var tunnelOption = new Option<string[]>("--tunnel", @"Tunnel configuration. May be specified multiple times.
Format: [bind_address:]bind_port:target_server:target_port
Example: 0.0.0.0:12345:github.com:22
Equivalent to: 12345:github.com:22
     bind_address: Local listener address. Legacy C# defaults to 0.0.0.0; Rust v11 defaults to 127.0.0.1.
     bind_port: Local listener port.
     target_server: Target server hostname or IP address.
     target_port: Target server port.") { Arity = ArgumentArity.ZeroOrMore };
            tunnelOption.AddAlias("-t");

            var keyOption = new Option<string>("--key", "Legacy C# authentication key; must be exactly 16 UTF-8 bytes.");
            keyOption.AddAlias("-k");

            var rustV11Option = new Option<bool>("--rust-v11", "Use the erebe/wstunnel Rust v11 WebSocket protocol.");
            var reverseSocksOption = new Option<string>("--reverse-socks", "Rust v11 reverse SOCKS5 listener: [remote_bind_ip:]port. Defaults to 127.0.0.1.");
            reverseSocksOption.AddAlias("-R");
            var pathPrefixOption = new Option<string>("--path-prefix", "Rust v11 HTTP upgrade path prefix. Default: v1.");
            var tlsVerifyOption = new Option<bool>("--tls-verify-certificate", "Verify the TLS certificate for Rust v11 wss:// connections. By default, matches Rust and does not verify it.");
            var maskFrameOption = new Option<bool>("--websocket-mask-frame", "Enable Rust v11 WebSocket frame masking. Matches Rust default: disabled.");

            var rootCommand = new RootCommand("WebSocket tunnel client");
            rootCommand.AddOption(serverOption);
            rootCommand.AddOption(tunnelOption);
            rootCommand.AddOption(keyOption);
            rootCommand.AddOption(rustV11Option);
            rootCommand.AddOption(reverseSocksOption);
            rootCommand.AddOption(pathPrefixOption);
            rootCommand.AddOption(tlsVerifyOption);
            rootCommand.AddOption(maskFrameOption);

            rootCommand.SetHandler(async (InvocationContext invocationContext) =>
            {
                var server = invocationContext.ParseResult.GetValueForOption(serverOption)!;
                var tunnels = invocationContext.ParseResult.GetValueForOption(tunnelOption);
                var key = invocationContext.ParseResult.GetValueForOption(keyOption);
                var rustV11 = invocationContext.ParseResult.GetValueForOption(rustV11Option);
                var reverseSocks = invocationContext.ParseResult.GetValueForOption(reverseSocksOption);
                var pathPrefix = invocationContext.ParseResult.GetValueForOption(pathPrefixOption);
                var tlsVerifyCertificate = invocationContext.ParseResult.GetValueForOption(tlsVerifyOption);
                var maskFrames = invocationContext.ParseResult.GetValueForOption(maskFrameOption);
                var stoppingToken = invocationContext.GetCancellationToken();
                invocationContext.ExitCode = 1;

                if (string.IsNullOrEmpty(server) || !(server.StartsWith("ws://", StringComparison.CurrentCultureIgnoreCase) || server.StartsWith("wss://", StringComparison.CurrentCultureIgnoreCase)))
                {
                    Console.WriteLine($"Invalid --server value '{server}'. It must start with ws:// or wss://.");
                    return;
                }

                try
                {
                    TunnelParam.server = new Uri(server);
                }
                catch
                {
                    Console.WriteLine($"Invalid --server URI: {server}");
                    return;
                }

                if (rustV11 && (TunnelParam.server.AbsolutePath.Trim('/').Length != 0 ||
                    !string.IsNullOrEmpty(TunnelParam.server.Query) || !string.IsNullOrEmpty(TunnelParam.server.Fragment)))
                {
                    Console.WriteLine("For Rust v11, --server may contain only scheme, host, and port. Use --path-prefix for the path.");
                    return;
                }

                var hasTunnels = tunnels?.Any() == true;
                var hasReverseSocks = !string.IsNullOrWhiteSpace(reverseSocks);
                if (!rustV11 && !hasTunnels)
                {
                    Console.WriteLine("The legacy C# protocol requires at least one --tunnel.");
                    return;
                }
                if (rustV11 && !hasTunnels && !hasReverseSocks)
                {
                    Console.WriteLine("Rust v11 mode requires --tunnel or --reverse-socks.");
                    return;
                }
                if (!rustV11 && hasReverseSocks)
                {
                    Console.WriteLine("--reverse-socks can only be used with --rust-v11.");
                    return;
                }
                if (rustV11 && !string.IsNullOrWhiteSpace(key))
                {
                    Console.WriteLine("--key belongs to the legacy C# protocol. For Rust v11, use --path-prefix instead.");
                    return;
                }
                if (!rustV11 && (pathPrefix != null || tlsVerifyCertificate || maskFrames))
                {
                    Console.WriteLine("--path-prefix, --tls-verify-certificate, and --websocket-mask-frame can only be used with --rust-v11.");
                    return;
                }

                if (!rustV11 && !string.IsNullOrWhiteSpace(key))
                {
                    var keyBytes = Encoding.UTF8.GetBytes(key);
                    if (keyBytes.Length != 16)
                    {
                        Console.WriteLine($"Invalid --key length. It must be exactly 16 UTF-8 bytes; actual length: {keyBytes.Length} bytes.");
                        return;
                    }
                    TunnelParam.param_key = keyBytes;
                }

                var connections = new List<TunnelParam>();
                foreach (var tunnel in tunnels ?? Array.Empty<string>())
                {
                    var values = tunnel.Split(':');
                    if (values.Length < 3 || values.Length > 4)
                    {
                        Console.WriteLine($"Invalid --tunnel value: {tunnel}.");
                        return;
                    }
                    var connection = new TunnelParam();
                    connection.bind_host = rustV11 ? IPAddress.Loopback : IPAddress.Any;
                    int index = 0;
                    if (values.Length == 4)
                    {
                        var bindHost = values[index++];
                        if (IPAddress.TryParse(bindHost, out var ip))
                        {
                            connection.bind_host = ip;
                        }
                        else
                        {
                            var host = await Dns.GetHostEntryAsync(bindHost);
                            if (host == null || host.AddressList?.Any() != true)
                            {
                                Console.WriteLine($"Invalid bind address '{bindHost}' in --tunnel '{tunnel}'.");
                                return;
                            }
                            connection.bind_host = host.AddressList[0];
                        }
                    }
                    if (!int.TryParse(values[index++], out var port) || port <= 0 || port > ushort.MaxValue)
                    {
                        Console.WriteLine($"Invalid local listener port in --tunnel '{tunnel}'.");
                        return;
                    }
                    connection.bind_port = port;
                    connection.host = values[index++];
                    if (string.IsNullOrEmpty(connection.host))
                    {
                        Console.WriteLine($"The target host is empty in --tunnel '{tunnel}'.");
                        return;
                    }
                    if (!int.TryParse(values[index++], out port) || port <= 0 || port > ushort.MaxValue)
                    {
                        Console.WriteLine($"Invalid target port in --tunnel '{tunnel}'.");
                        return;
                    }
                    connection.port = port;
                    if (!rustV11)
                        connection.key = TunnelParam.GetRandomKey();
                    connections.Add(connection);
                }

                Console.WriteLine($"Server: {server}");
                if (rustV11 && TunnelParam.server.Scheme == "wss" && !tlsVerifyCertificate)
                    Console.WriteLine("Warning: TLS certificate verification is disabled to match Rust's default behavior. For production, use a trusted certificate and --tls-verify-certificate.");
                if (rustV11)
                {
                    var prefix = string.IsNullOrWhiteSpace(pathPrefix) ? "v1" : pathPrefix!;
                    try
                    {
                        RustV11Protocol.EventsPath(prefix);
                    }
                    catch (ArgumentException ex)
                    {
                        Console.WriteLine($"Invalid --path-prefix: {ex.Message}");
                        return;
                    }

                    IPEndPoint? remoteBind = null;
                    if (hasReverseSocks)
                    {
                        try
                        {
                            remoteBind = ParseReverseBind(reverseSocks!);
                        }
                        catch (FormatException ex)
                        {
                            Console.WriteLine($"Invalid --reverse-socks value '{reverseSocks}': {ex.Message}");
                            return;
                        }
                    }

                    var tasks = connections
                        .Select(o => new RustForwardWorker(TunnelParam.server, o, prefix, tlsVerifyCertificate, maskFrames).RunAsync(stoppingToken))
                        .ToList();
                    if (remoteBind != null)
                        tasks.Add(new RustReverseWorker(TunnelParam.server, remoteBind, prefix, tlsVerifyCertificate, maskFrames).RunAsync(stoppingToken));

                    await Task.WhenAll(tasks);
                    invocationContext.ExitCode = 0;
                    return;
                }

                var workers = connections.Select(o => new TunnelWorker(o)).ToArray();
                var legacyTasks = workers.Select(o => o.RunAsync(stoppingToken)).ToArray();
                await Task.WhenAll(legacyTasks);
                invocationContext.ExitCode = 0;
            });

            return await new CommandLineBuilder(rootCommand)
                .UseVersionOption()
                .UseHelp()
                .UseParseErrorReporting()
                .UseExceptionHandler()
                .CancelOnProcessTermination()
                .Build()
                .InvokeAsync(args);
        }

        internal static void PrintArguments(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                Console.WriteLine("Arguments: <none>");
                return;
            }

            var formatted = new List<string>();
            var redactNext = false;
            foreach (var argument in args)
            {
                if (redactNext)
                {
                    formatted.Add("***");
                    redactNext = false;
                    continue;
                }

                if (argument == "--key" || argument == "-k")
                {
                    formatted.Add(argument);
                    redactNext = true;
                    continue;
                }
                if (argument.StartsWith("--key=", StringComparison.Ordinal) ||
                    argument.StartsWith("-k=", StringComparison.Ordinal))
                {
                    formatted.Add(argument.Substring(0, argument.IndexOf('=') + 1) + "***");
                    continue;
                }

                formatted.Add(QuoteArgument(argument));
            }
            Console.WriteLine("Arguments: " + string.Join(" ", formatted));
        }

        private static string QuoteArgument(string argument)
        {
            if (argument.Length > 0 && !argument.Any(char.IsWhiteSpace) && argument.IndexOf('"') < 0)
                return argument;
            return "\"" + argument.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        private static IPEndPoint ParseReverseBind(string value)
        {
            if (int.TryParse(value, out var portOnly))
            {
                ValidatePort(portOnly);
                return new IPEndPoint(IPAddress.Loopback, portOnly);
            }

            string addressText;
            string portText;
            if (value.StartsWith("[", StringComparison.Ordinal))
            {
                var closingBracket = value.IndexOf(']');
                if (closingBracket <= 1 || closingBracket + 1 >= value.Length || value[closingBracket + 1] != ':')
                    throw new FormatException("Use the [::1]:1080 format for an IPv6 address.");
                addressText = value.Substring(1, closingBracket - 1);
                portText = value.Substring(closingBracket + 2);
            }
            else
            {
                var separator = value.LastIndexOf(':');
                if (separator <= 0 || value.IndexOf(':') != separator)
                    throw new FormatException("Use 127.0.0.1:1080, 1080, or [::1]:1080.");
                addressText = value.Substring(0, separator);
                portText = value.Substring(separator + 1);
            }

            if (!IPAddress.TryParse(addressText, out var address))
                throw new FormatException("The Rust reverse listener requires an IP address, not a hostname.");
            if (!int.TryParse(portText, out var port))
                throw new FormatException("The port must be numeric.");
            ValidatePort(port);
            return new IPEndPoint(address, port);
        }

        private static void ValidatePort(int port)
        {
            if (port <= 0 || port > ushort.MaxValue)
                throw new FormatException("The port must be between 1 and 65535.");
        }
    }
}
