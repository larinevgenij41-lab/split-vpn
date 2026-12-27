using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using SplitVpn.Core.Net;
using SplitVpn.Core.Update;

namespace SplitVpn.Core.Tests.Update;

public sealed class PackageDownloaderTests : IDisposable
{
    private static readonly Uri Primary = new("https://github.com/o/r/releases/download/v1/SplitVpn.msi");
    private static readonly Uri Mirror = new("https://mirror.example.org/SplitVpn.msi");

    private readonly string _root = Path.Combine(Path.GetTempPath(), "splitvpn-package-" + Guid.NewGuid().ToString("N"));
    private readonly byte[] _body = Encoding.UTF8.GetBytes(new string('п', 4096));

    public PackageDownloaderTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Временный каталог уберёт система.
        }
    }

    private string Partial => Path.Combine(_root, "SplitVpn.msi.part");

    private string Package => Path.Combine(_root, "SplitVpn.msi");

    private string Hash => Convert.ToHexStringLower(SHA256.HashData(_body));

    [Fact]
    public async Task Success_WritesPackageAndRemovesPartial()
    {
        var reported = new List<long>();
        var result = await Download(new ScriptedHandler(_ => ScriptedHandler.Ok(_body)), new Progress(reported));

        Assert.True(result.Success);
        Assert.Equal(_body.Length, result.Bytes);
        Assert.True(File.Exists(Package));
        Assert.False(File.Exists(Partial));
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
        Assert.NotEmpty(reported);
    }

    [Fact]
    public async Task DestinationUnavailable_ReportsVerifiedBytesAndRetriesWithoutNetwork()
    {
        Directory.CreateDirectory(Package);
        var result = await Download(new ScriptedHandler(_ => ScriptedHandler.Ok(_body)));
        Assert.False(result.Success);
        Assert.Equal(_body.Length, result.Bytes);
        Directory.Delete(Package);
        var retried = await Download(new ScriptedHandler(_ => throw new InvalidOperationException()));
        Assert.True(retried.Success);
        Assert.True(File.Exists(Package));
    }

    [Fact]
    public async Task ChecksumMismatch_DiscardsEverything()
    {
        var other = Encoding.UTF8.GetBytes(new string('ч', 4096));
        var result = await Download(new ScriptedHandler(_ => ScriptedHandler.Ok(other)));

        Assert.False(result.Success);
        Assert.True(result.PartialDiscarded);
        Assert.False(File.Exists(Package));
        Assert.False(File.Exists(Partial));
    }

    /// <summary>Подменённый файл на основном адресе не закрывает исправное зеркало: хеш проверяется по каждому источнику.</summary>
    [Fact]
    public async Task ChecksumMismatchOnPrimary_FallsBackToMirror()
    {
        var other = Encoding.UTF8.GetBytes(new string('ч', 4096));
        var asked = new List<Uri>();
        var result = await Download(new ScriptedHandler(request =>
        {
            asked.Add(request.RequestUri!);
            return ScriptedHandler.Ok(request.RequestUri == Primary ? other : _body);
        }));

        Assert.True(result.Success);
        Assert.Equal(Mirror, result.Url);
        Assert.Equal([Primary, Mirror], asked);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
        Assert.False(File.Exists(Partial));
    }

    [Fact]
    public async Task WrongSizeOnPrimary_FallsBackToMirror()
    {
        var result = await Download(new ScriptedHandler(request =>
            ScriptedHandler.Ok(request.RequestUri == Primary ? new byte[_body.Length + 100] : _body)));

        Assert.True(result.Success);
        Assert.Equal(Mirror, result.Url);
    }

    [Fact]
    public async Task LongerThanPromised_IsRejected()
    {
        var result = await Download(new ScriptedHandler(_ => ScriptedHandler.Ok(new byte[_body.Length + 100])));

        Assert.Equal(FetchFailure.TooLarge, result.Failure);
        Assert.False(File.Exists(Partial));
    }

    /// <summary>Обрыв связи сохраняет недокачанное: следующая попытка продолжит с того же места.</summary>
    [Fact]
    public async Task BrokenStream_KeepsPartial()
    {
        var handler = new ScriptedHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new BrokenStream(_body)) });

        var result = await Download(handler);

        Assert.Equal(FetchFailure.Network, result.Failure);
        Assert.True(File.Exists(Partial));
        Assert.True(new FileInfo(Partial).Length > 0);
    }

    [Fact]
    public async Task Resume_ContinuesFromRange()
    {
        var half = _body.Length / 2;
        await File.WriteAllBytesAsync(Partial, _body[..half], TestContext.Current.CancellationToken);
        RangeHeaderValue? requested = null;
        var handler = new ScriptedHandler(request =>
        {
            requested = request.Headers.Range;
            var from = (int)(request.Headers.Range?.Ranges.First().From ?? 0);
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_body[from..]) };
            response.Content.Headers.ContentRange = new ContentRangeHeaderValue(from, _body.Length - 1, _body.Length);
            return response;
        });

        var result = await Download(handler);

        Assert.True(result.Success);
        Assert.Equal(half, requested?.Ranges.First().From);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    /// <summary>Файл докачан целиком, а проверка суммы прервалась: при следующей попытке он проверяется без загрузки.</summary>
    [Fact]
    public async Task CompletePartial_IsVerifiedWithoutDownload()
    {
        await File.WriteAllBytesAsync(Partial, _body, TestContext.Current.CancellationToken);
        var requests = 0;

        var result = await Download(new ScriptedHandler(_ =>
        {
            requests++;
            return ScriptedHandler.Ok(_body);
        }));

        Assert.True(result.Success);
        Assert.Equal(0, requests);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    /// <summary>Часть ответа начинается не там, где кончился файл: дописывать нельзя, файл качается заново.</summary>
    [Fact]
    public async Task Resume_WrongContentRange_RestartsFromZero()
    {
        var half = _body.Length / 2;
        await File.WriteAllBytesAsync(Partial, _body[..half], TestContext.Current.CancellationToken);
        var handler = new ScriptedHandler(request =>
        {
            if (request.Headers.Range is null)
            {
                return ScriptedHandler.Ok(_body);
            }

            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_body[(half - 10)..]) };
            response.Content.Headers.ContentRange = new ContentRangeHeaderValue(half - 10, _body.Length - 1, _body.Length);
            return response;
        });

        var result = await Download(handler);

        Assert.True(result.Success);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    /// <summary>Источник не понял докачку и отдал файл целиком: запись начинается с нуля, а не дописывается.</summary>
    [Fact]
    public async Task ResumeIgnoredByServer_RewritesFromStart()
    {
        await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);

        var result = await Download(new ScriptedHandler(_ => ScriptedHandler.Ok(_body)));

        Assert.True(result.Success);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task MirrorCanResumeAfterRangeRefusalAndFailedRestart()
    {
        await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);
        var result = await Download(new ScriptedHandler(request =>
        {
            if (request.RequestUri == Primary)
            {
                return new HttpResponseMessage(request.Headers.Range is null
                    ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.RequestedRangeNotSatisfiable);
            }
            Assert.Equal(100, request.Headers.Range?.Ranges.Single().From);
            var reply = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_body[100..]) };
            reply.Content.Headers.ContentRange = new ContentRangeHeaderValue(100, _body.Length - 1, _body.Length);
            return reply;
        }));
        Assert.True(result.Success);
    }

    [Fact]
    public async Task UnusableFullResponsesPreserveLongerPartial()
    {
        await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);
        var result = await Download(new ScriptedHandler(request => ScriptedHandler.Ok(
            request.RequestUri == Primary ? new byte[_body.Length + 1] : new byte[30])));
        Assert.False(result.Success);
        Assert.Equal(100, result.Bytes);
        Assert.False(result.PartialDiscarded);
        Assert.Equal(_body[..100], await File.ReadAllBytesAsync(Partial, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task RangeNotSatisfiable_StartsOver()
    {
        await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);
        var calls = 0;
        var handler = new ScriptedHandler(request =>
        {
            calls++;
            return request.Headers.Range is not null
                ? new HttpResponseMessage(HttpStatusCode.RequestedRangeNotSatisfiable)
                : ScriptedHandler.Ok(_body);
        });

        var result = await Download(handler);

        Assert.True(result.Success);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task NotFound_FallsBackToMirror()
    {
        var handler = new ScriptedHandler(request => request.RequestUri == Primary
            ? new HttpResponseMessage(HttpStatusCode.NotFound)
            : ScriptedHandler.Ok(_body));

        var result = await Download(handler);

        Assert.True(result.Success);
        Assert.Equal(Mirror, result.Url);
    }

    [Fact]
    public async Task RateLimitBeforePartialMirror_ReportsActualProgress()
    {
        var result = await Download(new ScriptedHandler(request => request.RequestUri == Primary
            ? new HttpResponseMessage(HttpStatusCode.TooManyRequests)
            : ScriptedHandler.Ok(_body[..100])));
        Assert.Equal(FetchFailure.RateLimited, result.Failure);
        Assert.Equal(100, result.Bytes);
        Assert.Equal(result.Bytes, new FileInfo(Partial).Length);
    }

    /// <summary>Ограничение частоты у всех источников: зеркала перебраны, срок повтора берётся из ответа.</summary>
    [Fact]
    public async Task RateLimitedEverywhere_TriesMirrorsAndReportsRetryAfter()
    {
        var calls = 0;
        var handler = new ScriptedHandler(_ =>
        {
            calls++;
            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(30));
            return response;
        });

        var result = await Download(handler);

        Assert.Equal(FetchFailure.RateLimited, result.Failure);
        Assert.Equal(2, calls);
        Assert.Equal(TimeSpan.FromMinutes(30), result.RetryAfter);
    }

    [Fact]
    public async Task ContentLengthOverPromise_IsRejectedBeforeReading()
    {
        var handler = new ScriptedHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(_body) };
            response.Content.Headers.ContentLength = _body.Length + 1000;
            return response;
        });

        var result = await Download(handler);

        Assert.Equal(FetchFailure.TooLarge, result.Failure);
    }

    [Fact]
    public async Task IdleSource_TimesOut()
    {
        var handler = new ScriptedHandler(async (_, token) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(5), token);
            return ScriptedHandler.Ok(_body);
        });

        var result = await Download(handler, idleTimeout: TimeSpan.FromMilliseconds(50));

        Assert.Equal(FetchFailure.Timeout, result.Failure);
    }

    /// <summary>Аудит ID23: предел - отсутствие данных, а не общая длительность: медленная, но живая загрузка проходит.</summary>
    [Fact]
    public async Task SlowButActiveSource_DoesNotTimeOut()
    {
        var handler = new ScriptedHandler(_ =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStream(_body, chunk: 512, delay: TimeSpan.FromMilliseconds(40))) });

        // Всё тело идёт ~320 мс, предел простоя - 150 мс: общий срок вышел бы, простоя нет.
        var result = await Download(handler, idleTimeout: TimeSpan.FromMilliseconds(150));

        Assert.True(result.Success);
    }

    private sealed class SlowStream(byte[] data, int chunk, TimeSpan delay) : Stream
    {
        private int _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => _position; set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position >= data.Length)
            {
                return 0;
            }

            await Task.Delay(delay, cancellationToken);
            var count = Math.Min(Math.Min(chunk, buffer.Length), data.Length - _position);
            data.AsMemory(_position, count).CopyTo(buffer);
            _position += count;
            return count;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// Живая, но очень медленная загрузка упирается в общий срок попытки: результат — срок (не сбой источника),
    /// недокачанное остаётся, и следующая попытка докачивает его, а не начинает заново.
    /// </summary>
    [Fact]
    public async Task SlowSource_HitsAttemptDeadline_AndNextAttemptResumes()
    {
        var slow = new ScriptedHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStream(_body, chunk: 256, delay: TimeSpan.FromMilliseconds(30))) };
            response.Headers.AcceptRanges.Add("bytes");
            return response;
        });
        var first = await new PackageDownloader(new HttpClient(slow), TimeSpan.FromSeconds(5), spareDiskBytes: 0, attemptTimeout: TimeSpan.FromMilliseconds(200))
            .DownloadAsync([Primary, Mirror], Partial, Package, _body.Length, Hash, null, TestContext.Current.CancellationToken);

        Assert.False(first.Success);
        Assert.True(first.DeadlineReached);
        Assert.True(first.Progressed);
        Assert.Equal(FetchFailure.Timeout, first.Failure);
        Assert.False(first.PartialDiscarded);
        Assert.InRange(first.Bytes, 1, _body.Length - 1);
        Assert.Equal(first.Bytes, new FileInfo(Partial).Length);

        RangeHeaderValue? requested = null;
        var resume = new ScriptedHandler(request =>
        {
            requested = request.Headers.Range;
            var from = (int)(request.Headers.Range?.Ranges.First().From ?? 0);
            var response = new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_body[from..]) };
            response.Content.Headers.ContentRange = new ContentRangeHeaderValue(from, _body.Length - 1, _body.Length);
            return response;
        });
        var second = await new PackageDownloader(new HttpClient(resume), spareDiskBytes: 0)
            .DownloadAsync([Primary], Partial, Package, _body.Length, Hash, null, TestContext.Current.CancellationToken);

        Assert.True(second.Success);
        Assert.Equal(first.Bytes, requested?.Ranges.First().From);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// Источник без докачки: не объявил Accept-Ranges или на диапазон ответил файлом целиком. Обрыв по сроку попытки
    /// начинал бы каждую следующую с нуля, и на медленном канале загрузка не кончилась бы никогда: срок не действует,
    /// живая загрузка доходит до конца (её обрывает только предел простоя).
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SlowSourceWithoutResume_IsNotCutByAttemptDeadline(bool rangeIgnored)
    {
        if (rangeIgnored)
        {
            await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);
        }

        var slow = new ScriptedHandler(_ =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStream(_body, chunk: 512, delay: TimeSpan.FromMilliseconds(30))) };
            if (rangeIgnored)
            {
                response.Headers.AcceptRanges.Add("bytes");
            }

            return response;
        });
        var result = await new PackageDownloader(new HttpClient(slow), TimeSpan.FromSeconds(5), spareDiskBytes: 0, attemptTimeout: TimeSpan.FromMilliseconds(100))
            .DownloadAsync([Primary], Partial, Package, _body.Length, Hash, null, TestContext.Current.CancellationToken);

        Assert.True(result.Success, result.Message);
        Assert.False(result.DeadlineReached);
        Assert.Equal(_body, await File.ReadAllBytesAsync(Package, TestContext.Current.CancellationToken));
    }

    /// <summary>Отмена вызывающим (пропуск версии, остановка службы) — не срок попытки: она по-прежнему выбрасывается.</summary>
    [Fact]
    public async Task CallerCancellation_IsNotReportedAsDeadline()
    {
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        var slow = new ScriptedHandler(_ =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStream(_body, chunk: 256, delay: TimeSpan.FromMilliseconds(30))) });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new PackageDownloader(new HttpClient(slow), TimeSpan.FromSeconds(5), spareDiskBytes: 0)
            .DownloadAsync([Primary], Partial, Package, _body.Length, Hash, null, cancel.Token));
    }

    [Fact]
    public async Task CorruptCompletePartial_RetriesTheOnlyMirror()
    {
        await File.WriteAllBytesAsync(Partial, new byte[_body.Length], TestContext.Current.CancellationToken);
        using var client = new HttpClient(new ScriptedHandler(request =>
        {
            Assert.Null(request.Headers.Range);
            return ScriptedHandler.Ok(_body);
        }));
        var result = await new PackageDownloader(client, spareDiskBytes: 0).DownloadAsync(
            [Primary], Partial, Package, _body.Length, Hash, null, TestContext.Current.CancellationToken);
        Assert.True(result.Success);
    }

    [Fact]
    public async Task MissingContentRange_RestartsOnSameMirror()
    {
        await File.WriteAllBytesAsync(Partial, _body[..100], TestContext.Current.CancellationToken);
        var requests = 0;
        using var client = new HttpClient(new ScriptedHandler(request =>
        {
            requests++;
            return request.Headers.Range is null ? ScriptedHandler.Ok(_body)
                : new HttpResponseMessage(HttpStatusCode.PartialContent) { Content = new ByteArrayContent(_body[100..]) };
        }));
        var result = await new PackageDownloader(client, spareDiskBytes: 0).DownloadAsync(
            [Primary], Partial, Package, _body.Length, Hash, null, TestContext.Current.CancellationToken);
        Assert.True(result.Success);
        Assert.Equal(2, requests);
    }

    [Fact]
    public async Task NoUrls_IsReported()
    {
        var downloader = new PackageDownloader(new HttpClient(new ScriptedHandler(_ => ScriptedHandler.Ok(_body))), spareDiskBytes: 0);

        var result = await downloader.DownloadAsync([], Partial, Package, _body.Length, Hash, null, CancellationToken.None);

        Assert.False(result.Success);
        Assert.NotNull(result.Message);
    }

    private Task<PackageDownloadResult> Download(HttpMessageHandler handler, IProgress<long>? progress = null, TimeSpan? idleTimeout = null)
    {
        var downloader = new PackageDownloader(new HttpClient(handler), idleTimeout, spareDiskBytes: 0);
        return downloader.DownloadAsync([Primary, Mirror], Partial, Package, _body.Length, Hash, progress, CancellationToken.None);
    }

    private sealed class Progress(List<long> reported) : IProgress<long>
    {
        public void Report(long value) => reported.Add(value);
    }
}
