using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using SplitVpn.Core.Net;

namespace SplitVpn.Core.Update;

public sealed record PackageDownloadResult
{
    public bool Success { get; init; }

    public FetchFailure Failure { get; init; }

    public string? Message { get; init; }

    public TimeSpan? RetryAfter { get; init; }

    /// <summary>Сколько байт лежит в недокачанном файле: показывается в ходе загрузки.</summary>
    public long Bytes { get; init; }

    public Uri? Url { get; init; }

    /// <summary>Недокачанный файл выброшен: следующая попытка начнётся с нуля.</summary>
    public bool PartialDiscarded { get; init; }

    /// <summary>
    /// Хоть один источник отдал файл полного размера, но не с той контрольной суммой: повтор того же выпуска
    /// вероятно снова скачает тот же неверный файл, и вызывающий откладывает его, а не повторяет каждый час.
    /// </summary>
    public bool HashMismatch { get; init; }

    /// <summary>Попытка упёрлась в общий срок загрузки: недокачанный файл оставлен, следующая попытка его докачает.</summary>
    public bool DeadlineReached { get; init; }

    /// <summary>
    /// Попытка, упёршаяся в срок, оставила недокачанный файл длиннее, чем он был в её начале: следующая попытка докачает
    /// больше, чем могла эта. Срок действует, только пока источник поддерживает докачку, поэтому это не случайный
    /// перезапуск с нуля.
    /// </summary>
    public bool Progressed { get; init; }
}

/// <summary>
/// Загрузка установщика с докачкой и проверкой SHA-256. Установщик весит десятки мегабайт, поэтому
/// он пишется потоком в файл рядом с каталогом обновлений, а не держится в памяти, и обрыв связи
/// не начинает загрузку заново. Итоговый файл появляется только после совпадения контрольной суммы.
/// </summary>
public sealed class PackageDownloader(HttpClient client, TimeSpan? idleTimeout = null, long spareDiskBytes = PackageDownloader.SpareDiskBytes, TimeSpan? attemptTimeout = null)
{
    /// <summary>Запас на распаковку установщиком Windows в собственный кэш сверх самого файла.</summary>
    public const long SpareDiskBytes = 200L * 1024 * 1024;

    /// <summary>
    /// Общий срок одной попытки загрузки. Предел простоя ловит только оборванную связь: очень медленная, но живая
    /// загрузка шла бы часами, и всё это время проверка обновлений отвечала бы «уже идёт». По сроку попытка
    /// кончается, недокачанный файл остаётся, и следующая попытка продолжает с того же места.
    /// <para>
    /// Срок действует, только пока докачка возможна: источник ответил на диапазон частью (206) или, когда диапазон не
    /// запрашивался, объявил Accept-Ranges: bytes. Источник без докачки каждую попытку начинал бы с нуля, и на медленном
    /// канале загрузка не кончилась бы никогда: его загрузку обрывает только предел простоя.
    /// </para>
    /// </summary>
    public static readonly TimeSpan DefaultAttemptTimeout = TimeSpan.FromMinutes(30);

    private const int BufferBytes = 81920;

    private readonly TimeSpan _idleTimeout = idleTimeout ?? TimeSpan.FromSeconds(60);

    private readonly TimeSpan _attemptTimeout = attemptTimeout ?? DefaultAttemptTimeout;

    public async Task<PackageDownloadResult> DownloadAsync(
        IReadOnlyList<Uri> urls,
        string partialPath,
        string packagePath,
        long expectedSize,
        string expectedSha256,
        IProgress<long>? progress,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(urls);
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var deadline = new AttemptDeadline(attempt, _attemptTimeout);
        var startBytes = PartialLength(partialPath);
        try
        {
            var result = await DownloadAttemptAsync(urls, partialPath, packagePath, expectedSize, expectedSha256, progress, deadline, attempt.Token);
            // Срок мог проявиться и ошибкой чтения, а не отменой: это тот же срок, а не сбой источника.
            return !result.Success && !result.HashMismatch && Expired() ? Deadline() : result;
        }
        catch (OperationCanceledException) when (Expired())
        {
            return Deadline();
        }

        bool Expired() => attempt.IsCancellationRequested && !cancellationToken.IsCancellationRequested;

        PackageDownloadResult Deadline()
        {
            var bytes = PartialLength(partialPath);
            return new()
            {
                Failure = FetchFailure.Timeout,
                Message = string.Create(CultureInfo.InvariantCulture,
                    $"Загрузка установщика не уложилась в {_attemptTimeout.TotalMinutes:0.#} мин: она продолжится со скачанного места."),
                Bytes = bytes,
                DeadlineReached = true,
                Progressed = bytes > startBytes,
            };
        }
    }

    /// <summary>
    /// Общий срок попытки (<see cref="DefaultAttemptTimeout"/>), который взводится по ответу источника: только если докачка
    /// возможна. Отсчёт идёт от начала попытки; ответ источника без докачки срок снимает.
    /// </summary>
    private sealed class AttemptDeadline(CancellationTokenSource attempt, TimeSpan timeout)
    {
        private readonly long _started = System.Diagnostics.Stopwatch.GetTimestamp();

        public void Arm(bool resumable)
        {
            if (attempt.IsCancellationRequested)
            {
                return;
            }

            var left = timeout - System.Diagnostics.Stopwatch.GetElapsedTime(_started);
            attempt.CancelAfter(!resumable ? Timeout.InfiniteTimeSpan : left > TimeSpan.Zero ? left : TimeSpan.Zero);
        }
    }

    private async Task<PackageDownloadResult> DownloadAttemptAsync(
        IReadOnlyList<Uri> urls,
        string partialPath,
        string packagePath,
        long expectedSize,
        string expectedSha256,
        IProgress<long>? progress,
        AttemptDeadline deadline,
        CancellationToken cancellationToken)
    {
        PackageDownloadResult? last = null;
        // Ограничение частоты у одного источника не закрывает зеркала: срок повтора возвращается, только если
        // не скачалось ни с одного.
        PackageDownloadResult? rateLimited = null;
        var mismatch = false;
        foreach (var url in urls)
        {
            var reusable = PartialLength(partialPath);
            if (reusable > expectedSize) { reusable = 0; }
            if (FreeSpaceProblem(partialPath, expectedSize - reusable + spareDiskBytes) is { } space)
            {
                return new PackageDownloadResult { Failure = FetchFailure.Network, Message = space, HashMismatch = mismatch };
            }

            last = await DownloadFromSourceAsync(url, true);
            if (!last.Success && last.PartialDiscarded && reusable > 0)
            {
                // Несовпадение после докачки могло быть виной старого куска, а не источника: в счёт идёт попытка с нуля.
                last = await DownloadFromSourceAsync(url, false);
            }

            mismatch |= last.HashMismatch;

            if (last.Success) { return last; }
            if (last.Failure == FetchFailure.RateLimited) { rateLimited ??= last; }
        }

        var failed = rateLimited ?? last ?? new PackageDownloadResult { Failure = FetchFailure.Network, Message = "Не задан адрес установщика." };
        // Причину и срок повтора берём у ограничившего запросы сервера, состояние файла — после последнего зеркала.
        return failed with { HashMismatch = mismatch, Bytes = PartialLength(partialPath), PartialDiscarded = last?.PartialDiscarded == true };

        async Task<PackageDownloadResult> DownloadFromSourceAsync(Uri url, bool resume)
        {
            var fetched = await FetchAsync(url, partialPath, expectedSize, progress, resume, deadline, cancellationToken);
            if (fetched.Success)
            {
                string actual;
                try
                {
                    actual = await ComputeSha256Async(partialPath, cancellationToken);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Файл занят антивирусом или пропал: он остаётся, следующая попытка проверит его снова.
                    return Failed(url, HttpFailureClassifier.FromException(ex, url), PartialLength(partialPath));
                }

                if (string.Equals(actual, expectedSha256, StringComparison.Ordinal))
                {
                    try
                    {
                        File.Move(partialPath, packagePath, overwrite: true);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // Установщик может удерживать прежний файл. Уже проверенная загрузка пригодна для повтора.
                        return Failed(url, DescribeWriteFailure(ex, url), PartialLength(partialPath));
                    }
                    return fetched with { Bytes = expectedSize };
                }

                // Источник отдал не тот файл (подмена на пути или испорченное зеркало): файл отброшен,
                // следующий источник качает с нуля — SHA-256 из подписанного манифеста проверит и его.
                TryDelete(partialPath);
                return new PackageDownloadResult
                {
                    Failure = FetchFailure.Network,
                    Message = "Контрольная сумма установщика не совпала: файл отброшен.",
                    Url = url,
                    PartialDiscarded = true,
                    HashMismatch = true,
                };
            }

            return fetched;
        }
    }

    /// <summary>Свободного места должно хватить на сам файл и на кэш установщика Windows.</summary>
    private static string? FreeSpaceProblem(string path, long needed)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            if (string.IsNullOrEmpty(root))
            {
                return null;
            }

            var free = new DriveInfo(root).AvailableFreeSpace;
            return free >= needed
                ? null
                : string.Create(CultureInfo.InvariantCulture,
                    $"Недостаточно места на диске {root}: нужно около {needed / (1024 * 1024)} МБ, свободно {free / (1024 * 1024)} МБ.");
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            // Не удалось узнать свободное место — попробуем скачать и разберёмся по ошибке записи.
            return null;
        }
    }

    private async Task<PackageDownloadResult> FetchAsync(
        Uri url, string partialPath, long expectedSize, IProgress<long>? progress, bool allowResume, AttemptDeadline deadline,
        CancellationToken cancellationToken)
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        idle.CancelAfter(_idleTimeout);
        try
        {
            var existing = allowResume ? PartialLength(partialPath) : 0;
            if (existing == expectedSize)
            {
                // Файл докачан целиком, но проверка суммы прервалась (служба остановилась): качать заново не нужно,
                // сумму проверит вызывающий, и при несовпадении файл будет отброшен.
                return new PackageDownloadResult { Success = true, Bytes = existing, Url = url };
            }

            if (existing > expectedSize)
            {
                // Файл длиннее обещанного: источник сменился или запись повреждена.
                TryDelete(partialPath);
                existing = 0;
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            if (existing > 0)
            {
                request.Headers.Range = new RangeHeaderValue(existing, null);
            }

            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idle.Token);
            if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable && existing > 0)
            {
                // Пока полный ответ не получен, прежний файл пригоден для докачки с другого зеркала.
                response.Dispose();
                return await FetchAsync(url, partialPath, expectedSize, progress, allowResume: false, deadline, cancellationToken);
            }

            if (HttpFailureClassifier.Classify(response) is { } problem)
            {
                return Failed(url, problem, PartialLength(partialPath));
            }

            if (response.StatusCode == HttpStatusCode.NotModified)
            {
                return Failed(url, new FetchProblem(FetchFailure.HttpError, HttpFailureClassifier.Describe(response)), existing);
            }

            // Сервер проигнорировал докачку и отдал файл целиком: начинаем запись с нуля.
            var append = existing > 0 && response.StatusCode == HttpStatusCode.PartialContent;
            var range = response.Content.Headers.ContentRange;
            if (response.StatusCode == HttpStatusCode.PartialContent
                && (range is null || !string.Equals(range.Unit, "bytes", StringComparison.OrdinalIgnoreCase)
                    || range.From != existing || range.To != expectedSize - 1 || range.Length != expectedSize))
            {
                if (!append) { return Failed(url, new FetchProblem(FetchFailure.Network, "Некорректный диапазон установщика."), existing); }
                // Часть начинается не там, где кончился файл: дописывание испортило бы его. Качаем заново.
                response.Dispose();
                return await FetchAsync(url, partialPath, expectedSize, progress, allowResume: false, deadline, cancellationToken);
            }

            // Срок попытки - только когда обрыв по нему не потеряет скачанное: источник ответил частью на диапазон или,
            // если диапазон не запрашивался, объявил докачку. Ответ целиком на диапазон - источник её не поддерживает.
            deadline.Arm(append || (existing == 0 && response.StatusCode == HttpStatusCode.OK
                && response.Headers.AcceptRanges.Any(r => string.Equals(r, "bytes", StringComparison.OrdinalIgnoreCase))));

            var written = append ? existing : 0;
            if (response.Content.Headers.ContentLength is { } length)
            {
                // Заголовок известен до перезаписи. Короткий ответ на запрос целого файла не должен терять прогресс.
                var saved = append ? existing : PartialLength(partialPath);
                if (length > expectedSize - written)
                {
                    return Failed(url, new FetchProblem(FetchFailure.TooLarge, "Размер установщика не совпал с манифестом."), saved);
                }
                if (!append && saved > 0 && length <= saved)
                {
                    return Failed(url, new FetchProblem(FetchFailure.Network, "Источник вернул неполный установщик."), saved);
                }
            }

            written = await WriteAsync(response, partialPath, append, written, expectedSize, progress, idle, cancellationToken);
            if (written < 0)
            {
                TryDelete(partialPath);
                return Failed(url, new FetchProblem(FetchFailure.TooLarge, "Размер установщика не совпал с манифестом."), 0, discarded: true);
            }

            return written == expectedSize
                ? new PackageDownloadResult { Success = true, Bytes = written, Url = url }
                : Failed(url, new FetchProblem(FetchFailure.Network, "Загрузка установщика не завершена."), written);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return Failed(url, new FetchProblem(FetchFailure.Timeout, "Источник перестал отвечать во время загрузки."), PartialLength(partialPath));
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or UnauthorizedAccessException)
        {
            return Failed(url, DescribeWriteFailure(ex, url), PartialLength(partialPath));
        }
    }

    /// <summary>Пишет тело в файл; возвращает итоговую длину или −1, если тело оказалось длиннее обещанного.</summary>
    private async Task<long> WriteAsync(
        HttpResponseMessage response, string partialPath, bool append, long written, long expectedSize,
        IProgress<long>? progress, CancellationTokenSource idle, CancellationToken cancellationToken)
    {
        var timeout = idle.Token;
        await using var stream = await response.Content.ReadAsStreamAsync(timeout);
        idle.CancelAfter(Timeout.InfiniteTimeSpan);
        await using var file = new FileStream(partialPath, append ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.None);
        var buffer = new byte[BufferBytes];
        while (true)
        {
            // Предел относится к отсутствию данных, а не ко всей загрузке: каждое успешное чтение продлевает срок.
            idle.CancelAfter(_idleTimeout);
            var read = await stream.ReadAsync(buffer, timeout);
            idle.CancelAfter(Timeout.InfiniteTimeSpan);
            if (read == 0) { break; }
            written += read;
            if (written > expectedSize)
            {
                return -1;
            }

            await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            progress?.Report(written);
        }

        await file.FlushAsync(cancellationToken);
        return written;
    }

    private static async Task<string> ComputeSha256Async(string path, CancellationToken cancellationToken)
    {
        await using var file = File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(file, cancellationToken));
    }

    private static FetchProblem DescribeWriteFailure(Exception exception, Uri url)
    {
        // ERROR_DISK_FULL и ERROR_HANDLE_DISK_FULL: место кончилось уже во время записи.
        const int DiskFull = unchecked((int)0x80070070);
        const int HandleDiskFull = unchecked((int)0x80070027);
        return exception is IOException && exception.HResult is DiskFull or HandleDiskFull
            ? new FetchProblem(FetchFailure.Network, "На диске закончилось место во время загрузки установщика.")
            : HttpFailureClassifier.FromException(exception, url);
    }

    private static long PartialLength(string path)
    {
        try
        {
            return File.Exists(path) ? new FileInfo(path).Length : 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Файл занят: следующая попытка перезапишет его целиком.
        }
    }

    private static PackageDownloadResult Failed(Uri? url, FetchProblem problem, long bytes, bool discarded = false) => new()
    {
        Failure = problem.Failure,
        Message = problem.Message,
        RetryAfter = problem.RetryAfter,
        Bytes = bytes,
        Url = url,
        PartialDiscarded = discarded,
    };
}
