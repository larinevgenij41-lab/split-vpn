using System.Net;
using System.Net.Http.Headers;
using SplitVpn.Core.Net;

namespace SplitVpn.Core.Geo;

public enum GeoFetchStatus
{
    Downloaded,
    NotModified,
    Failed,
}

public sealed record PreparedGeoList(byte[] Content, string SourceId, GeoValidationOptions Options, string Text, GeoValidationResult Validation);

public sealed record GeoFetchResult
{
    public GeoFetchStatus Status { get; init; }

    public PreparedGeoList? Prepared { get; init; }

    public byte[]? Content { get; init; }

    public string? ETag { get; init; }

    public DateTimeOffset? LastModified { get; init; }

    public Uri? Url { get; init; }

    public FetchFailure Failure { get; init; }

    public string? Message { get; init; }

    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>Загрузка списка по HTTPS с ETag, таймаутом и ограничением размера; скачанное не исполняется.</summary>
public sealed class GeoDownloader
{
    public const long DefaultMaxBytes = 16 * 1024 * 1024;

    private readonly HttpClient _client;
    private readonly TimeSpan _timeout;
    private readonly long _maxBytes;
    private readonly GeoValidationOptions _validation;

    public GeoDownloader(HttpClient client, TimeSpan? timeout = null, long maxBytes = DefaultMaxBytes, GeoValidationOptions? validation = null)
    {
        _client = client;
        _timeout = timeout ?? TimeSpan.FromSeconds(60);
        _maxBytes = maxBytes;
        _validation = validation ?? new GeoValidationOptions { MinV4Count = 1 };
    }

    /// <summary>
    /// Перебирает основной адрес и зеркала. Ограничение частоты (429) одного источника не останавливает перебор:
    /// лимит основного хоста не должен закрывать зеркала. Отказ «лимит» со сроком повтора возвращается, только
    /// если не ответил ни один источник.
    /// </summary>
    public async Task<GeoFetchResult> FetchAsync(IGeoSource source, string? etag, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        GeoFetchResult? last = null;
        GeoFetchResult? rateLimited = null;
        foreach (var url in source.Urls)
        {
            // ETag относится к основному адресу: у зеркал свои значения.
            last = await FetchOneAsync(url, url == source.Urls[0] ? etag : null, cancellationToken);
            if (last.Content is { } content)
            {
                var problem = Prepare(source, content, out var prepared);
                last = problem is null ? last with { Prepared = prepared } : Failed(url, new FetchProblem(FetchFailure.HttpError, problem));
            }
            if (last.Status != GeoFetchStatus.Failed)
            {
                return last;
            }

            if (last.Failure == FetchFailure.RateLimited)
            {
                rateLimited ??= last;
            }
        }

        return rateLimited ?? last ?? Failed(null, new FetchProblem(FetchFailure.Network, "Источник не содержит адресов."));
    }

    private string? Prepare(IGeoSource source, byte[] content, out PreparedGeoList? prepared)
    {
        prepared = null;
        try
        {
            var text = source.ToCidrText(content);
            var parsed = GeoListParser.Parse(text);
            var validation = GeoValidator.Validate(parsed, _validation);
            if (!validation.IsValid) { return string.Join(" ", validation.Problems); }
            prepared = new PreparedGeoList(content, source.Id, _validation, text, validation);
            return null;
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException or ArgumentException)
        {
            return "Неверный формат списка сетей: " + ex.Message;
        }
    }

    private async Task<GeoFetchResult> FetchOneAsync(Uri url, string? etag, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeout);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            if (!string.IsNullOrEmpty(etag) && EntityTagHeaderValue.TryParse(etag, out var tag))
            {
                request.Headers.IfNoneMatch.Add(tag);
            }

            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode == HttpStatusCode.NotModified && request.Headers.IfNoneMatch.Count == 0)
            {
                return Failed(url, new FetchProblem(FetchFailure.HttpError, "Источник ответил 304 на запрос без условия."));
            }

            return await InterpretAsync(url, response, timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failed(url, new FetchProblem(FetchFailure.Timeout, HttpFailureClassifier.TimeoutMessage));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return Failed(url, HttpFailureClassifier.FromException(ex, url));
        }
    }

    private async Task<GeoFetchResult> InterpretAsync(Uri url, HttpResponseMessage response, CancellationToken token)
    {
        if (HttpFailureClassifier.Classify(response) is { } problem)
        {
            return Failed(url, problem);
        }

        if (response.StatusCode == HttpStatusCode.NotModified)
        {
            return new GeoFetchResult { Status = GeoFetchStatus.NotModified, Url = url, ETag = response.Headers.ETag?.ToString() };
        }

        if (response.StatusCode == HttpStatusCode.PartialContent || response.Content.Headers.ContentRange is not null)
        {
            return Failed(url, new FetchProblem(FetchFailure.HttpError, "Источник вернул только часть списка сетей."));
        }

        var content = await HttpBody.ReadLimitedAsync(response.Content, _maxBytes, token);
        if (content is null)
        {
            return Failed(url, new FetchProblem(FetchFailure.TooLarge, HttpFailureClassifier.TooLargeMessage));
        }

        return new GeoFetchResult
        {
            Status = GeoFetchStatus.Downloaded,
            Content = content,
            Url = url,
            ETag = response.Headers.ETag?.ToString(),
            LastModified = response.Content.Headers.LastModified,
        };
    }

    private static GeoFetchResult Failed(Uri? url, FetchProblem problem) => new()
    {
        Status = GeoFetchStatus.Failed,
        Url = url,
        Failure = problem.Failure,
        Message = problem.Message,
        RetryAfter = problem.RetryAfter,
    };
}
