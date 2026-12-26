using System.Text;
using Microsoft.Extensions.Logging;
using SplitVpn.Core.Geo;
using SplitVpn.Core.Ipc;
using SplitVpn.Core.Net;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;

namespace SplitVpn.Service.Coordination;

/// <summary>
/// Автообновляемый список адресов: загрузка активной версии, плановая проверка обновлений, импорт,
/// откат и ручное подтверждение. Новая ревизия становится активной только после успешной сверки системы.
/// Списков два — RU-база и список обхода блокировок; у каждого своё хранилище и свои настройки обновления.
/// </summary>
internal sealed class GeoManager(ServiceDependencies deps, GeoListKind kind = GeoListKind.Geo)
{
    private readonly GeoStore _store = new(kind == GeoListKind.Bypass ? deps.Stores.Paths.Bypass : deps.Stores.Paths.Geo)
    {
        OnCorrupt = deps.CorruptFiles.Add,
        OnCleanupError = ex => deps.Logger.LogWarning(ex, "Не удалось удалить устаревшие ревизии списка {List}", kind),
    };

    private Task<IpcResponse>? _fetch;
    private Task<IpcResponse>? _import;
    private long _contentGeneration;

    internal Task FetchWork => _fetch ?? Task.CompletedTask;

    public GeoListKind Kind => kind;

    /// <summary>Как список называется в журнале и сообщениях интерфейса.</summary>
    public string Title => kind == GeoListKind.Bypass ? "Список обхода блокировок" : "RU-база";

    public RangeSet ActiveSet { get; private set; } = RangeSet.Empty;

    public GeoRevision? ActiveRevision { get; private set; }

    public bool HasBase => ActiveSet.Count > 0;

    /// <summary>
    /// Состояние хранилища базы. Читается из файла один раз и заменяется при каждом изменении через этот класс:
    /// снимок состояния для интерфейса строится после каждой работы очереди и не должен каждый раз читать диск.
    /// Только из очереди актора.
    /// </summary>
    public GeoStoreState StoreState => _state ??= _store.LoadState();

    private GeoStoreState? _state;

    /// <summary>Активная версия не прочиталась (файл занят антивирусом, сбой диска): когда пробовать снова.</summary>
    private DateTimeOffset? _reloadAt;

    private static readonly TimeSpan ReloadRetry = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Активная версия на диске повреждена (не прошла проверку): рабочим набором служит предыдущая версия или пустой
    /// набор, пока источник не отдаст список заново. Пока признак стоит, ETag не отправляется (иначе ответ 304 оставил
    /// бы повреждённую версию), а то же содержимое, что у активной версии, восстанавливает её.
    /// </summary>
    private bool _activeDamaged;

    public void LoadActive()
    {
        _reloadAt = null;
        try
        {
            LoadActiveCore();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Список есть, но сейчас не читается: без повтора база была бы пуста до следующей плановой проверки (дни).
            deps.Logger.LogWarning(ex, "{List}: активная версия не прочитана, повтор через минуту", Title);
            _reloadAt = deps.Time.GetUtcNow() + ReloadRetry;
        }
    }

    private void LoadActiveCore()
    {
        _activeDamaged = false;
        var state = _state = _store.LoadState();
        if (state.Active is null)
        {
            ActiveSet = RangeSet.Empty;
            ActiveRevision = null;
            return;
        }

        var validation = _store.HasRevision(state.Active)
            ? GeoUpdateEvaluator.LoadRevision(_store, state.Active, GeoValidationOptions.For(kind))
            : null;
        if (validation is { IsValid: true })
        {
            ActiveSet = validation.V4;
            ActiveRevision = _store.ReadRevisionMeta(state.Active);
            return;
        }

        // Повреждённый список активной версии иначе оставлял бы базу пустой до плановой проверки (до IntervalDays суток):
        // всё это время её адреса шли бы в цель по умолчанию. Рабочим набором становится предыдущая версия, если она
        // цела; на диске ничего не меняется - откат пометил бы повреждённую копию пропускаемой, и то же содержимое из
        // источника потом не применилось бы. Проверка источника назначается сразу.
        _activeDamaged = true;
        ActiveSet = RangeSet.Empty;
        ActiveRevision = null;
        var fallback = "";
        if (state.Previous is { } previous && previous != state.Active && _store.HasRevision(previous))
        {
            var previousValidation = GeoUpdateEvaluator.LoadRevision(_store, previous, GeoValidationOptions.For(kind));
            if (previousValidation.IsValid)
            {
                ActiveSet = previousValidation.V4;
                ActiveRevision = _store.ReadRevisionMeta(previous);
                fallback = " Пока используется предыдущая версия.";
            }
        }

        var reason = validation is null ? "нет файла списка или его описания" : string.Join(" ", validation.Problems);
        var text = $"{Title}: активная версия повреждена ({reason}).{fallback} Список будет загружен заново при ближайшей проверке.";
        deps.Journal.Add("Ошибка", text);
        deps.Logger.LogWarning("{Event}", text);
        Save(state with { NextCheckUtc = deps.Time.GetUtcNow() });
    }

    /// <summary>Плановая проверка: по сроку, только при обычной сети или поднятом туннеле.</summary>
    public Task TickAsync(Coordinator coordinator, CancellationToken cancellationToken)
    {
        // Срок повтора дальше своего интервала - часы перевели назад: повтор не ждёт величину перевода.
        if (_reloadAt is { } reloadAt && (deps.Time.GetUtcNow() >= reloadAt || reloadAt - deps.Time.GetUtcNow() > ReloadRetry))
        {
            var before = ActiveSet;
            LoadActive();
            if (!ReferenceEquals(before, ActiveSet))
            {
                coordinator.Facts.ReconcilePending = true;
            }
        }

        var settings = UpdateSettings(coordinator);
        var state = StoreState;
        var now = deps.Time.GetUtcNow();
        var due = state.NextCheckUtc is null || now >= state.NextCheckUtc
            // Часы перевели назад (были убежавшими вперёд): срок в далёком будущем иначе заморозил бы обновление списка.
            || state.LastCheckUtc > now + TimeSpan.FromHours(2);
        if (!settings.AutoUpdate || !due || _fetch is { IsCompleted: false } || !coordinator.NetworkPathAllowed)
        {
            return Task.CompletedTask;
        }

        if (settings.DeferOnMetered && deps.IsMeteredNetwork())
        {
            // Фоновая загрузка в лимитной сети откладывается на час; ручная («Проверить сейчас») доступна.
            Save(state with
            {
                LastCheckUtc = state.LastCheckUtc > now ? null : state.LastCheckUtc,
                NextCheckUtc = now.AddHours(1), LastResult = "Отложено: лимитная сеть.",
            });
            return Task.CompletedTask;
        }

        _ = BeginUpdateNowAsync(coordinator, cancellationToken);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Обновление по команде без блокировки очереди актора: проверка допустимости — в очереди (метод
    /// вызывается из неё), загрузка — на пуле потоков, применение — снова через очередь.
    /// </summary>
    public Task<IpcResponse> BeginUpdateNowAsync(Coordinator coordinator, CancellationToken cancellationToken)
    {
        if (_fetch is { IsCompleted: false } || _import is { IsCompleted: false })
        {
            return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.Busy, "Обновление списка уже выполняется."));
        }

        if (!coordinator.NetworkPathAllowed)
        {
            return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.Busy, "Обновление базы возможно при подключённом VPN или с обычным интернетом."));
        }

        // Источник, поколение и HTTP-валидатор читаются в акторе, до ухода в фоновую работу.
        IGeoSource source;
        try
        {
            source = GeoSourceFactory.Create(UpdateSettings(coordinator));
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException or ArgumentException)
        {
            // Неверный адрес источника (ручная правка файла, чужая версия) не должен ронять очередь актора:
            // эта попытка пропускается, следующая - через час, а не на каждом тике.
            deps.Logger.LogWarning(ex, "{List}: источник списка задан неверно, обновление пропущено", Title);
            var message = "Источник списка задан неверно: " + ex.Message;
            var now = deps.Time.GetUtcNow();
            Save(StoreState with { LastCheckUtc = now, NextCheckUtc = now.AddHours(1), LastResult = message });
            return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.Failed, message));
        }

        var generation = _contentGeneration;
        var etag = !_activeDamaged && HasBase && StoreState.Active is { } active && _store.HasRevision(active) && source.Urls.Count > 0 && StoreState.LastETagUrl == source.Urls[0].AbsoluteUri
            ? StoreState.LastETag : null;
        _fetch = Task.Run(() => FetchAsync(coordinator, source, generation, etag, cancellationToken), CancellationToken.None);
        return _fetch;
    }

    public Task<IpcResponse> ImportAsync(Coordinator coordinator, string content, CancellationToken cancellationToken)
    {
        if (_import is { IsCompleted: false })
        {
            return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.Busy, "Импорт уже выполняется."));
        }
        var generation = ++_contentGeneration;
        var state = StoreState;
        var previous = !_activeDamaged && state.Active is { } active && _store.HasRevision(active) ? ActiveSet : RangeSet.Empty;
        _import = Task.Run(async () =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var source = GeoSourceFactory.ForImport();
            var info = new GeoRevisionInfo(null, deps.Time.GetUtcNow(), null, null);
            var evaluation = GeoUpdateEvaluator.Evaluate(Encoding.UTF8.GetBytes(content), source, state, previous, info,
                validation: GeoValidationOptions.For(kind), thresholds: GeoAnomalyThresholds.For(kind), isManual: true);
            cancellationToken.ThrowIfCancellationRequested();
            using var staged = evaluation.Revision is { } revision
                ? _store.StageRevision(GeoUpdateEvaluator.ToStoredBytes(evaluation.CidrText!), revision) : null;
            return await coordinator.EnqueueResultAsync<IpcResponse>(kind + ":Import", async () =>
            {
                if (generation != _contentGeneration)
                {
                    return IpcResponse.Failure(IpcErrorCodes.Busy, "Версия списка изменилась во время импорта.");
                }
                if (staged is null)
                {
                    return Finish(coordinator, evaluation.Message, new GeoFetchResult(), evaluation.Outcome == GeoEvaluationOutcome.Unchanged);
                }
                staged.Publish();
                return await ActivateAsync(coordinator, evaluation.Revision!.Id, true, cancellationToken, evaluation.Validation);
            }, cancellationToken);
        }, cancellationToken);
        return _import;
    }

    public async Task<IpcResponse> RollbackAsync(Coordinator coordinator, CancellationToken cancellationToken)
    {
        var state = StoreState;
        if (state.Previous is null || state.Active is null || !_store.HasRevision(state.Previous))
        {
            return IpcResponse.Failure(IpcErrorCodes.NotFound, $"{Title}: предыдущей версии нет.");
        }

        _contentGeneration++;
        var error = await ApplyRevisionAsync(coordinator, state.Previous,
            () => _store.Rollback() ?? throw new InvalidOperationException("Предыдущая версия больше не доступна."), cancellationToken);
        return FinishActivation(coordinator, error, "Возвращена предыдущая версия, заменённая ревизия пропускается.");
    }

    private IpcResponse? CheckPending(string? expected)
    {
        if (StoreState.Pending is not { } pending)
        {
            return IpcResponse.Failure(IpcErrorCodes.NotFound, $"{Title}: нет версии, ожидающей подтверждения.");
        }

        return expected == pending ? null : IpcResponse.Failure(IpcErrorCodes.Busy,
            $"{Title}: подтвердите версию заново. Обновите сведения о списке и проверьте изменения.");
    }

    public async Task<IpcResponse> AcceptPendingAsync(Coordinator coordinator, string? expected, CancellationToken cancellationToken)
    {
        if (CheckPending(expected) is { } error) { return error; }
        _contentGeneration++;
        return await ActivateAsync(coordinator, expected!, skipReplaced: false, cancellationToken);
    }

    public IpcResponse RejectPending(string? expected)
    {
        if (CheckPending(expected) is { } error) { return error; }
        _contentGeneration++;
        _state = _store.RejectPending();
        return IpcResponse.Success();
    }

    public IpcResponse ClearSkipped()
    {
        _contentGeneration++;
        _state = _store.ClearSkipped();
        return IpcResponse.Success();
    }

    /// <summary>Настройки обновления своего списка: у RU-базы и списка обхода блокировок они раздельные.</summary>
    private GeoUpdateSettings UpdateSettings(Coordinator coordinator) =>
        kind == GeoListKind.Bypass ? coordinator.Settings.BypassUpdate : coordinator.Settings.GeoUpdate;

    /// <summary>
    /// Состояние сначала в памяти: при сбое записи (диск полон) срок следующей проверки всё равно сдвигается,
    /// иначе список скачивался бы заново на каждом тике.
    /// </summary>
    private void Save(GeoStoreState state)
    {
        _state = state;
        try
        {
            _store.SaveState(state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            deps.Logger.LogWarning(ex, "{List}: состояние не сохранено в файл", Title);
        }
    }

    private async Task<IpcResponse> FetchAsync(Coordinator coordinator, IGeoSource source, long generation,
        string? etag, CancellationToken cancellationToken)
    {
        try
        {
            var fetch = await FetchContentAsync(source, etag, cancellationToken);
            // Работа считается завершённой только после применения результата в очереди.
            return await coordinator.EnqueueResultAsync<IpcResponse>(kind + ":Downloaded", () =>
            {
                var current = GeoSourceFactory.Create(UpdateSettings(coordinator));
                if (generation != _contentGeneration || source.Id != current.Id || !source.Urls.SequenceEqual(current.Urls))
                {
                    return Task.FromResult(IpcResponse.Failure(IpcErrorCodes.Busy, "Результат загрузки устарел: источник или версия списка изменились."));
                }

                return ProcessAsync(coordinator, fetch, isManual: false, cancellationToken, source);
            }, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return IpcResponse.Failure(IpcErrorCodes.Failed, "Обновление списка прервано.");
        }
        catch (Exception ex)
        {
            deps.Logger.LogError(ex, "{List}: обновление списка прервано", Title);
            return IpcResponse.Failure(IpcErrorCodes.Failed, "Обновление списка прервано: " + ex.Message);
        }
    }

    private async Task<GeoFetchResult> FetchContentAsync(IGeoSource source, string? etag, CancellationToken cancellationToken)
    {
        try
        {
            return await new GeoDownloader(deps.Http, validation: GeoValidationOptions.For(kind)).FetchAsync(source, etag, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Неожиданная ошибка HTTP тоже проходит через Finish: повтор — через час, не на каждом тике.
            return new GeoFetchResult { Status = GeoFetchStatus.Failed, Failure = FetchFailure.Network, Message = ex.Message };
        }
    }

    /// <summary>
    /// Любая ошибка обработки (разбор, запись ревизии, активация) завершает проверку как неуспешную:
    /// иначе срок следующей проверки остаётся в прошлом и база скачивается на каждом тике.
    /// </summary>
    private async Task<IpcResponse> ProcessAsync(Coordinator coordinator, GeoFetchResult fetch, bool isManual, CancellationToken cancellationToken, IGeoSource? sourceOverride = null)
    {
        try
        {
            return await ProcessCoreAsync(coordinator, fetch, isManual, cancellationToken, sourceOverride);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            deps.Logger.LogError(ex, "{List}: ошибка обработки обновления", Title);
            return Finish(coordinator, $"Ошибка обработки базы ({ex.GetType().Name}): {ex.Message}",
                new GeoFetchResult { Status = GeoFetchStatus.Failed, Message = ex.Message }, success: false);
        }
    }

    private async Task<IpcResponse> ProcessCoreAsync(Coordinator coordinator, GeoFetchResult fetch, bool isManual, CancellationToken cancellationToken, IGeoSource? sourceOverride = null)
    {
        if (fetch.Status != GeoFetchStatus.Downloaded || fetch.Content is null)
        {
            return Finish(coordinator, fetch.Status == GeoFetchStatus.NotModified ? "База не изменилась (HTTP 304)." : "Ошибка загрузки: " + fetch.Message, fetch, success: fetch.Status == GeoFetchStatus.NotModified);
        }

        var source = sourceOverride ?? GeoSourceFactory.Create(UpdateSettings(coordinator));
        var info = new GeoRevisionInfo(fetch.Url, deps.Time.GetUtcNow(), fetch.LastModified, fetch.ETag);
        var baseline = _activeDamaged || (StoreState.Active is { } current && _store.HasRevision(current)) ? ActiveSet : RangeSet.Empty;
        if (_activeDamaged && GeoStore.ComputeId(fetch.Content) == StoreState.Active)
        {
            // Источник отдал содержимое повреждённой активной версии: оно её восстанавливает, а не считается «неизменным»
            // рядом с предыдущей версией, служащей пока рабочим набором.
            baseline = RangeSet.Empty;
        }

        var evaluation = GeoUpdateEvaluator.Evaluate(fetch.Content, source, StoreState, baseline, info,
            validation: GeoValidationOptions.For(kind), thresholds: GeoAnomalyThresholds.For(kind), isManual: isManual, prepared: fetch.Prepared);
        return evaluation.Outcome switch
        {
            GeoEvaluationOutcome.Accept => await StoreAndActivateAsync(coordinator, evaluation, isManual, cancellationToken),
            GeoEvaluationOutcome.NeedsReview => HoldForReview(coordinator, evaluation, fetch),
            _ => Finish(coordinator, evaluation.Message, fetch, success: evaluation.Outcome != GeoEvaluationOutcome.Rejected),
        };
    }

    private async Task<IpcResponse> StoreAndActivateAsync(Coordinator coordinator, GeoEvaluation evaluation, bool isManual, CancellationToken cancellationToken)
    {
        _store.SaveRevision(GeoUpdateEvaluator.ToStoredBytes(evaluation.CidrText!), evaluation.Revision!);
        return await ActivateAsync(coordinator, evaluation.Revision!.Id, skipReplaced: isManual, cancellationToken, evaluation.Validation);
    }

    private IpcResponse HoldForReview(Coordinator coordinator, GeoEvaluation evaluation, GeoFetchResult fetch)
    {
        _store.SaveRevision(GeoUpdateEvaluator.ToStoredBytes(evaluation.CidrText!), evaluation.Revision!);
        var diff = evaluation.Diff!;
        _state = _store.SetPending(evaluation.Revision!.Id, $"покрытие изменилось на {diff.AddressChangeShare:P1}, число диапазонов на {diff.CountChangeShare:P1}");
        return Finish(coordinator, evaluation.Message, fetch, success: true);
    }

    private async Task<IpcResponse> ActivateAsync(Coordinator coordinator, string revisionId, bool skipReplaced, CancellationToken cancellationToken, GeoValidationResult? prepared = null)
    {
        var error = await ApplyRevisionAsync(coordinator, revisionId,
            () => _store.Activate(revisionId, skipReplaced, _activeDamaged), cancellationToken, prepared);
        return FinishActivation(coordinator, error, "База обновлена.");
    }

    /// <summary>Проверка и применение предшествуют фиксации active/previous на диске.</summary>
    private async Task<string?> ApplyRevisionAsync(Coordinator coordinator, string revisionId, Func<GeoStoreState> commit,
        CancellationToken cancellationToken, GeoValidationResult? prepared = null)
    {
        var previousSet = ActiveSet;
        var previousRevision = ActiveRevision;
        var changed = false;
        try
        {
            var revision = _store.ReadRevisionMeta(revisionId);
            if (revision is null || revision.Id != revisionId)
            {
                return "Описание сохранённой версии отсутствует или повреждено.";
            }

            var validation = prepared ?? GeoUpdateEvaluator.LoadRevision(_store, revisionId, GeoValidationOptions.For(kind));
            if (!validation.IsValid)
            {
                return "Сохранённая версия не прошла проверку: " + string.Join(" ", validation.Problems);
            }

            cancellationToken.ThrowIfCancellationRequested();
            ActiveSet = validation.V4;
            ActiveRevision = revision;
            changed = true;
            await coordinator.ReconcileAsync(cancellationToken);
            // Неудачей активации считается только сбой политики, WFP или маршрутов: занятый порт 53 или
            // отказ дозвона к новой базе адресов отношения не имеют.
            if (!coordinator.Facts.PolicyApplied && coordinator.Facts.PartialError is { } error)
            {
                throw new InvalidOperationException(error);
            }

            cancellationToken.ThrowIfCancellationRequested();
            _state = commit();
            _activeDamaged = false;
            return null;
        }
        catch (Exception ex)
        {
            ActiveSet = previousSet;
            ActiveRevision = previousRevision;
            if (changed && !cancellationToken.IsCancellationRequested)
            {
                await coordinator.ReconcileAsync(cancellationToken);
            }

            if (ex is OperationCanceledException && cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            deps.Logger.LogWarning(ex, "{List}: версия не применена, сохранена прежняя", Title);
            return "Версия не применена: " + ex.Message
                + (changed && coordinator.Facts.PartialError is { } restoreError ? " Ошибка восстановления прежней политики: " + restoreError : " Прежняя версия сохранена.");
        }
    }

    private IpcResponse FinishActivation(Coordinator coordinator, string? error, string successMessage) =>
        Finish(coordinator, error ?? successMessage, new GeoFetchResult
        {
            Status = error is null ? GeoFetchStatus.Downloaded : GeoFetchStatus.Failed,
            ETag = error is null ? ActiveRevision?.ETag : null,
            Url = error is null && Uri.TryCreate(ActiveRevision?.Url, UriKind.Absolute, out var url) ? url : null,
        }, success: error is null);

    private IpcResponse Finish(Coordinator coordinator, string message, GeoFetchResult fetch, bool success)
    {
        var now = deps.Time.GetUtcNow();
        var interval = TimeSpan.FromDays(Math.Max(1, UpdateSettings(coordinator).IntervalDays));
        var retry = success ? interval : TimeSpan.FromHours(1);
        if (fetch.RetryAfter is { } after && after > retry)
        {
            retry = after;
        }

        var jitter = TimeSpan.FromMinutes(deps.Random.Next(0, 60));
        var state = StoreState;
        var downloaded = fetch.Status == GeoFetchStatus.Downloaded && success;
        Save(state with
        {
            LastCheckUtc = now,
            NextCheckUtc = now + retry + jitter,
            LastResult = message,
            LastETag = downloaded ? fetch.ETag : state.LastETag,
            LastETagUrl = downloaded ? fetch.Url?.AbsoluteUri : state.LastETagUrl,
        });
        coordinator.Journal(success ? "Сведения" : "Ошибка", Title + ": " + message);
        return success ? IpcResponse.Success(coordinator.BuildStatus()) : IpcResponse.Failure(IpcErrorCodes.Failed, message);
    }
}
