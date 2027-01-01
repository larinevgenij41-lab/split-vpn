using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SplitVpn.Core.Dns;
using SplitVpn.Windows.Dns;
using SplitVpn.Windows.SshTunnel;

namespace SplitVpn.Service.Tests;

/// <summary>
/// DNS для WireGuard: к молчащему UDP присоединяется TCP, срок одного сервера общий. Серверы слушают loopback,
/// проверка связи привязана к его интерфейсу: наружу ничего не уходит.
/// </summary>
public sealed class DnsWireGuardTimingTests
{
    private static readonly TimeSpan SlowTcp = TimeSpan.FromMilliseconds(2500);
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    /// <summary>Срок попытки больше ожидания в тесте: соединение закрывает отмена, а не истёкший срок.</summary>
    private static readonly TimeSpan LongAttempt = TimeSpan.FromMinutes(5);

    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>Число запасных серверов не сокращает время основного.</summary>
    [Fact]
    public Task Proxy_SlowTcpOfFirstServer_IsAcceptedForAnyServerCount() => ForEachCountAsync(async count =>
    {
        await using var servers = new ServerSet([new Upstream { Tcp = Reply.Address, TcpDelay = SlowTcp }, .. Enumerable.Range(1, count - 1).Select(_ => new Upstream { Udp = Reply.Servfail })]);

        Assert.True(IsAddress(await AskAsync(servers)), $"Серверов: {count}");
    });

    /// <summary>Остальные серверы молчат: связь доказывает только медленный TCP первого.</summary>
    [Fact]
    public Task Probe_SlowTcpOfFirstServer_IsAcceptedForAnyServerCount() => ForEachCountAsync(async count =>
    {
        await using var servers = new ServerSet([new Upstream { Tcp = Reply.Address, TcpDelay = SlowTcp }, .. Enumerable.Range(1, count - 1).Select(_ => new Upstream())]);

        Assert.True(await ProbeAsync(servers, Token), $"Серверов: {count}");
    });

    /// <summary>Настоящий TCP-клиент посредника с его сроком 10 с: два сервера молчат, третий отвечает только по TCP.</summary>
    [Fact]
    public async Task Proxy_ThirdServerOverTcp_AnswersTcpClientInTime()
    {
        await using var servers = new ServerSet([new Upstream(), new Upstream(), new Upstream { Tcp = Reply.Address }]);

        Assert.True(IsAddress(await AskOverTcpAsync(servers)));
    }

    /// <summary>Три сервера молчат по UDP, а по TCP отказывают или сообщают о сбое: до исправного четвёртого очередь доходит, пока клиент ждёт.</summary>
    [Theory]
    [InlineData(Reply.Closed)]
    [InlineData(Reply.Reset)]
    [InlineData(Reply.Servfail)]
    public async Task Proxy_FourthServerAfterTcpRefusals_AnswersTcpClientInTime(Reply tcp)
    {
        await using var servers = new ServerSet([.. Enumerable.Range(0, 3).Select(_ => new Upstream { Tcp = tcp }), new Upstream { Udp = Reply.Address }]);

        Assert.True(IsAddress(await AskOverTcpAsync(servers)));
    }

    /// <summary>TCP оборван сразу, но свой обычный срок UDP сохраняет.</summary>
    [Fact]
    public async Task UdpAnswerAfterTcpReset_IsAccepted()
    {
        await using var servers = new ServerSet([new Upstream { Tcp = Reply.Reset, Udp = Reply.Address, UdpAfter = s => s.TcpClosed, UdpDelay = TimeSpan.FromMilliseconds(500) }]);

        Assert.True(IsAddress(await ForwardAsync(servers, Token)));
        Assert.Equal(1, servers[0].TcpConnections);
    }

    /// <summary>Клиент уже получил SERVFAIL по TCP и закрыл соединение - только тогда UDP отвечает адресом.</summary>
    [Fact]
    public async Task Proxy_TcpServfail_WaitsForUdpAddress()
    {
        await using var servers = new ServerSet([new Upstream { Tcp = Reply.Servfail, Udp = Reply.Address, UdpAfter = s => s.TcpClosed }]);

        Assert.True(IsAddress(await AskAsync(servers)));
    }

    /// <summary>UDP отвечает SERVFAIL, когда TCP уже открыт, адрес по TCP приходит позже.</summary>
    [Fact]
    public async Task Proxy_LateUdpServfail_WaitsForTcpAddress()
    {
        await using var servers = new ServerSet([new Upstream
        {
            Udp = Reply.Servfail, UdpAfter = s => s.TcpOpened,
            Tcp = Reply.Address, TcpAfter = s => s.UdpSent, TcpDelay = TimeSpan.FromMilliseconds(300),
        }]);

        Assert.True(IsAddress(await AskAsync(servers)));
    }

    [Fact]
    public async Task Proxy_ServfailOverBothTransports_IsServfail()
    {
        await using var servers = new ServerSet([new Upstream { Tcp = Reply.Servfail, Udp = Reply.Servfail, UdpAfter = s => s.TcpClosed }]);

        Assert.Equal(2, DnsMessage.GetRcode(await AskAsync(servers)));
    }

    [Fact]
    public async Task Proxy_AllServersRefuse_IsRefused()
    {
        await using var servers = new ServerSet([new Upstream { Udp = Reply.Refused }, new Upstream { Tcp = Reply.Refused }]);

        Assert.Equal(5, DnsMessage.GetRcode(await AskAsync(servers)));
    }

    /// <summary>Проверке пути хватает любого ответа: добор усечённого и другой транспорт она не ждёт.</summary>
    [Theory]
    [InlineData(Reply.Truncated, Reply.Silent)]
    [InlineData(Reply.Silent, Reply.Truncated)]
    [InlineData(Reply.Silent, Reply.Servfail)]
    public async Task Probe_AnyAnswer_IsEnoughAtOnce(Reply udp, Reply tcp)
    {
        await using var servers = new ServerSet([new Upstream { Udp = udp, Tcp = tcp }]);
        var started = Stopwatch.GetTimestamp();

        Assert.True(await ProbeAsync(servers, Token));
        Assert.True(Stopwatch.GetElapsedTime(started) < SystemSshTunnelOps.ProbeTimeout / 2, $"Проверка заняла {Stopwatch.GetElapsedTime(started)}");
    }

    [Fact]
    public async Task Probe_CancelledBeforeAnyAnswer_Throws()
    {
        await using var servers = new ServerSet([new Upstream()]);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Token);

        var pending = ProbeAsync(servers, cancel.Token);
        await servers[0].TcpOpened.WaitAsync(Patience, Token);
        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    /// <summary>Ответ UDP пришёл после присоединения TCP: он принимается, а соединение TCP закрывается.</summary>
    [Fact]
    public async Task LateUdpAnswer_WinsOverPendingTcp()
    {
        await using var servers = new ServerSet([new Upstream { Udp = Reply.Address, UdpDelay = TimeSpan.FromMilliseconds(1500) }]);

        Assert.True(IsAddress(await ForwardAsync(servers, Token, LongAttempt)));
        await servers[0].TcpClosed.WaitAsync(Patience, Token);
    }

    /// <summary>Любой полный ответ UDP, включая отказ сервера, TCP не открывает. Повторы - на случай паузы загруженного ПК.</summary>
    [Theory]
    [InlineData(Reply.Address)]
    [InlineData(Reply.Servfail)]
    public async Task FastUdpAnswer_OpensNoTcpConnection(Reply udp)
    {
        for (var attempt = 1; ; attempt++)
        {
            await using var servers = new ServerSet([new Upstream { Udp = udp, Tcp = Reply.Address }]);
            var response = await ForwardAsync(servers, Token);
            if (servers[0].TcpConnections == 0)
            {
                Assert.Equal(udp == Reply.Address, IsAddress(response));
                return;
            }

            Assert.True(attempt < 5, "TCP открыт при быстром ответе UDP");
        }
    }

    /// <summary>Усечённый ответ и отказ порта UDP не ждут полсекунды.</summary>
    [Theory]
    [InlineData(Reply.Truncated)]
    [InlineData(Reply.Closed)]
    public async Task UnusableUdp_StartsTcpAtOnce(Reply udp)
    {
        await using var servers = new ServerSet([new Upstream { Udp = udp, Tcp = Reply.Address }]);
        var fastest = TimeSpan.MaxValue;
        for (var attempt = 0; attempt < 5 && fastest >= DnsForwarder.TcpJoinDelay; attempt++)
        {
            var started = Stopwatch.GetTimestamp();
            Assert.True(IsAddress(await ForwardAsync(servers, Token)));
            var elapsed = Stopwatch.GetElapsedTime(started);
            fastest = elapsed < fastest ? elapsed : fastest;
        }

        Assert.True(fastest < DnsForwarder.TcpJoinDelay, $"Быстрейший ответ через {fastest}");
    }

    /// <summary>Полного ответа нет ни у кого: усечённый ответ первого сервера остаётся запасным.</summary>
    [Fact]
    public async Task TruncatedUdp_IsKeptWhenNoServerGivesCompleteAnswer()
    {
        await using var servers = new ServerSet([new Upstream { Udp = Reply.Truncated }, new Upstream { Udp = Reply.Servfail }]);

        Assert.True(DnsMessage.IsTruncated((await ForwardAsync(servers, Token))!));
    }

    [Fact]
    public async Task CancellationDuringBothAttempts_ClosesTcpAndThrows()
    {
        await using var servers = new ServerSet([new Upstream()]);
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Token);

        var pending = ForwardAsync(servers, cancel.Token, LongAttempt);
        await servers[0].TcpOpened.WaitAsync(Patience, Token);
        await cancel.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        await servers[0].TcpClosed.WaitAsync(Patience, Token);
        Assert.Equal((1, 1), (servers[0].UdpQueries, servers[0].TcpConnections));
    }

    private static Task ForEachCountAsync(Func<int, Task> check) => Task.WhenAll(Enumerable.Range(1, 4).Select(check));

    private static byte[] Query() => DnsMessage.BuildQuery(0x4242, "site.example", DnsMessage.TypeA);

    private static bool IsAddress(byte[]? response) =>
        response is not null && DnsMessage.GetRcode(response) == 0 && DnsMessage.ReadAddresses(response).Count == 1;

    private static Task<byte[]?> ForwardAsync(ServerSet servers, CancellationToken token, TimeSpan? timeout = null) =>
        DnsForwarder.ForwardAsync(Query(), servers.Route().Servers, null, timeout ?? DnsForwarder.TimeoutFor(servers.Route()), tcpOnly: false, token, retryTcpOnSilence: true);

    private static async Task<bool> ProbeAsync(ServerSet servers, CancellationToken token)
    {
        using var ops = new SystemSshTunnelOps(Environment.ProcessPath!, Path.GetTempPath());
        return await ops.ProbeAsync(servers.Route((uint)NetworkInterface.LoopbackInterfaceIndex), token);
    }

    private static async Task<byte[]> AskAsync(ServerSet servers)
    {
        await using var proxy = Proxy(servers.Route());
        return (await proxy.HandleAsync(Query(), Token))!;
    }

    /// <summary>Запрос через настоящее соединение TCP с посредником: действует его срок клиента, 10 с.</summary>
    private static async Task<byte[]> AskOverTcpAsync(ServerSet servers)
    {
        await using var proxy = Proxy(servers.Route());
        proxy.Start(0);
        using var client = new TcpClient();
        await client.ConnectAsync(proxy.ListenEndPoint!, Token);
        var stream = client.GetStream();
        await stream.WriteAsync(Frame(Query()), Token);
        return await ReadFrameAsync(stream, Token);
    }

    private static DnsProxyServer Proxy(DnsRoute route) => new(IPAddress.Loopback, new DnsCache(TimeProvider.System))
    {
        Configuration = new DnsProxyConfiguration { Mode = DnsProxyMode.DirectAllowed, Direct = route },
    };

    private static byte[] Frame(byte[] message)
    {
        var framed = new byte[message.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)message.Length);
        message.CopyTo(framed, 2);
        return framed;
    }

    private static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[2];
        await stream.ReadExactlyAsync(header, token);
        var message = new byte[BinaryPrimitives.ReadUInt16BigEndian(header)];
        await stream.ReadExactlyAsync(message, token);
        return message;
    }

    /// <summary>Closed - порт закрыт, Reset - соединение TCP принято и сразу оборвано.</summary>
    public enum Reply { Silent, Address, Servfail, Refused, Truncated, Closed, Reset }

    private static byte[] Answer(byte[] query, Reply reply)
    {
        var answer = reply switch
        {
            Reply.Address => DnsMessage.BuildAddressResponse(query, [0xC0000201], 60),
            Reply.Servfail => DnsMessage.BuildServerFailure(query),
            Reply.Refused => DnsMessage.BuildEmptyResponse(query, 5),
            _ => DnsMessage.BuildEmptyResponse(query),
        };
        if (reply == Reply.Truncated) { answer[2] |= 0x02; }
        return answer;
    }

    private sealed class ServerSet(Upstream[] servers) : IAsyncDisposable
    {
        public Upstream this[int index] => servers[index];

        public DnsRoute Route(uint? index = null) => new([.. servers.Select(s => s.EndPoint)], index, RetryTcpOnSilence: true);

        public async ValueTask DisposeAsync()
        {
            foreach (var server in servers) { await server.DisposeAsync(); }
        }
    }

    /// <summary>Сервер на одном порту TCP и UDP. Silent принимает запрос, но не отвечает.</summary>
    private sealed class Upstream : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly Socket _udp;
        private readonly CancellationTokenSource _stop = new();
        private readonly TaskCompletionSource _opened = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _closed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task _loops;
        private readonly TaskCompletionSource _udpSent = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Reply _udpReply;
        private readonly Reply _tcpReply;
        private int _tcpConnections;
        private int _udpQueries;

        public Upstream()
        {
            (_listener, _udp) = BindPair();
            EndPoint = (IPEndPoint)_listener.LocalEndpoint;
            _loops = Task.WhenAll(Task.Run(TcpLoopAsync), Task.Run(UdpLoopAsync));
        }

        public IPEndPoint EndPoint { get; }

        public Reply Udp
        {
            get => _udpReply;
            init
            {
                _udpReply = value;
                if (value == Reply.Closed) { _udp.Dispose(); }
            }
        }

        public Reply Tcp
        {
            get => _tcpReply;
            init
            {
                _tcpReply = value;
                if (value == Reply.Closed) { _listener.Stop(); }
            }
        }

        /// <summary>Событие другого транспорта, после которого (и паузы) отправляется ответ.</summary>
        public Func<Upstream, Task>? UdpAfter { get; init; }
        public Func<Upstream, Task>? TcpAfter { get; init; }
        public TimeSpan UdpDelay { get; init; }
        public TimeSpan TcpDelay { get; init; }
        public Task UdpSent => _udpSent.Task;
        public Task TcpOpened => _opened.Task;
        public Task TcpClosed => _closed.Task;
        public int TcpConnections => Volatile.Read(ref _tcpConnections);
        public int UdpQueries => Volatile.Read(ref _udpQueries);

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            _listener.Stop();
            _udp.Dispose();
            await _loops;
            _stop.Dispose();
        }

        /// <summary>Порт, свободный для TCP, бывает занят или зарезервирован Windows для UDP: пара подбирается заново.</summary>
        private static (TcpListener Listener, Socket Udp) BindPair()
        {
            for (var attempt = 1; ; attempt++)
            {
                var listener = new TcpListener(IPAddress.Loopback, 0);
                var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    listener.Start();
                    udp.Bind(listener.LocalEndpoint);
                    return (listener, udp);
                }
                catch (SocketException ex)
                {
                    listener.Stop();
                    udp.Dispose();
                    if (attempt == 20 || ex.SocketErrorCode is not (SocketError.AddressAlreadyInUse or SocketError.AccessDenied)) { throw; }
                }
            }
        }

        private async Task TcpLoopAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    Interlocked.Increment(ref _tcpConnections);
                    _opened.TrySetResult();
                    if (Tcp == Reply.Reset)
                    {
                        client.LingerState = new LingerOption(true, 0);
                        client.Close();
                        _closed.TrySetResult();
                        continue;
                    }

                    var stream = client.GetStream();
                    var query = await ReadFrameAsync(stream, _stop.Token);
                    if (Tcp != Reply.Silent)
                    {
                        await (TcpAfter?.Invoke(this) ?? Task.CompletedTask).WaitAsync(_stop.Token);
                        await Task.Delay(TcpDelay, _stop.Token);
                        await stream.WriteAsync(Frame(Answer(query, Tcp)), _stop.Token);
                    }

                    // Клиент закрывает соединение сам: по ответу, по сроку или при отмене.
                    await stream.CopyToAsync(Stream.Null, _stop.Token);
                    _closed.TrySetResult();
                }
                catch (Exception ex) when (ex is SocketException or IOException)
                {
                    // Клиент оборвал соединение.
                    _closed.TrySetResult();
                }
                catch (Exception ex) when (ex is OperationCanceledException or InvalidOperationException)
                {
                    // Тест закончен или порт закрыт.
                    return;
                }
            }
        }

        private async Task UdpLoopAsync()
        {
            var buffer = new byte[4096];
            try
            {
                while (true)
                {
                    var received = await _udp.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), _stop.Token);
                    Interlocked.Increment(ref _udpQueries);
                    var query = buffer.AsSpan(0, received.ReceivedBytes).ToArray();
                    if (Udp == Reply.Silent) { continue; }
                    await (UdpAfter?.Invoke(this) ?? Task.CompletedTask).WaitAsync(_stop.Token);
                    await Task.Delay(UdpDelay, _stop.Token);
                    await _udp.SendToAsync(Answer(query, Udp), received.RemoteEndPoint, _stop.Token);
                    _udpSent.TrySetResult();
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or SocketException or ObjectDisposedException)
            {
                // Тест закончен или порт закрыт.
            }
        }
    }
}
