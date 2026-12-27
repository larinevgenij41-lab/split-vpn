using System.Security.Cryptography;
using System.Text.Json;
using SplitVpn.Core.Settings;

namespace SplitVpn.Core.Geo;

public sealed record GeoRevision
{
    /// <summary>SHA-256 содержимого в нижнем регистре — идентификатор версии.</summary>
    public required string Id { get; init; }

    public required string SourceId { get; init; }

    public string? Url { get; init; }

    public DateTimeOffset DownloadedUtc { get; init; }

    public DateTimeOffset? DataDateUtc { get; init; }

    public string? ETag { get; init; }

    public int V4Count { get; init; }

    public int V6Count { get; init; }

    public ulong V4Addresses { get; init; }
}

public sealed record GeoStoreState
{
    public string? Active { get; init; }

    public string? Previous { get; init; }

    public string? Pending { get; init; }

    public string? PendingReason { get; init; }

    /// <summary>Ревизии, от которых откатились или которые заменили импортом: автоматически не применяются.</summary>
    public IReadOnlyList<string> Skipped { get; init; } = [];

    public DateTimeOffset? LastCheckUtc { get; init; }

    public DateTimeOffset? NextCheckUtc { get; init; }

    public string? LastResult { get; init; }

    public string? LastETag { get; init; }

    /// <summary>Адрес, выдавший ETag: валидатор другого URL нельзя отправлять новому источнику.</summary>
    public string? LastETagUrl { get; init; }
}

/// <summary>Хранилище версий списка: active, previous, pending. Остальные ревизии удаляются.</summary>
public sealed class GeoStore
{
    private const string ListFileName = "list.txt";
    private const string MetaFileName = "meta.json";
    private const int MaxSkipped = 20;

    private readonly string _root;

    public GeoStore(string root)
    {
        _root = root;
        Directory.CreateDirectory(RevisionsRoot);
    }

    private string RevisionsRoot => Path.Combine(_root, "revisions");

    private string StatePath => Path.Combine(_root, "state.json");

    /// <summary>Куда сообщать о повреждённых файлах хранилища: журнал событий и предупреждение в статусе.</summary>
    public Action<CorruptFile>? OnCorrupt { get; init; }

    /// <summary>Ошибка уборки старых ревизий не отменяет уже записанное состояние.</summary>
    public Action<Exception>? OnCleanupError { get; init; }

    public static string ComputeId(ReadOnlySpan<byte> content) => Convert.ToHexStringLower(SHA256.HashData(content));

    /// <summary>
    /// Состояние хранилища. Повреждённый файл откладывается в копию, а состояние восстанавливается по сохранённым
    /// ревизиям и сразу записывается: иначе первая же фиксация сочла бы все ревизии лишними и удалила их.
    /// </summary>
    public GeoStoreState LoadState()
    {
        var corrupt = false;
        var state = SafeFile.Load(
            StatePath,
            text => JsonSerializer.Deserialize<GeoStoreState>(text, JsonDefaults.Options) is { } loaded
                // «null» вместо списка пропускаемых ревизий (ручная правка) ронял бы каждую проверку обновления.
                ? loaded with { Skipped = (loaded.Skipped ?? []).OfType<string>().ToList() }
                : null,
            () => new GeoStoreState(),
            "Состояние списка адресов было повреждено и восстановлено по последним сохранённым версиям",
            file =>
            {
                corrupt = true;
                OnCorrupt?.Invoke(file);
            });
        if (!corrupt && File.Exists(StatePath))
        {
            return state;
        }

        var recovered = RecoverState();
        if (corrupt || recovered.Active is not null) { SaveState(recovered); }
        return recovered;
    }

    /// <summary>Причина ожидания подтверждения у самой свежей ревизии после восстановления состояния.</summary>
    public const string RecoveredPendingReason = "состояние списка восстановлено после повреждения, подтвердите самую свежую версию";

    /// <summary>
    /// Состояние по ревизиям с читаемым описанием. Самая свежая могла ждать подтверждения (крупное изменение
    /// сохраняется в каталог ревизий до решения пользователя) или не примениться, поэтому при двух и более
    /// ревизиях активной становится вторая по свежести, а самая свежая — ожидающей подтверждения; третья —
    /// предыдущей. Единственная ревизия остаётся активной: выбора нет, а без неё база пуста.
    /// Список пропускаемых ревизий восстановить не из чего — он теряется, и отвергнутая прежде версия
    /// может снова прийти на подтверждение или примениться при следующей проверке.
    /// </summary>
    private GeoStoreState RecoverState()
    {
        var revisions = Directory.GetDirectories(RevisionsRoot)
            .Select(Path.GetFileName)
            .OfType<string>()
            .Where(id => !id.EndsWith(".tmp", StringComparison.Ordinal) && File.Exists(Path.Combine(RevisionsRoot, id, ListFileName)))
            .Select(id => ReadRevisionMeta(id) is { } meta && meta.Id == id ? meta : null)
            .OfType<GeoRevision>()
            .OrderByDescending(meta => meta.DownloadedUtc)
            .ToList();
        if (revisions.Count < 2)
        {
            return new GeoStoreState { Active = revisions.ElementAtOrDefault(0)?.Id };
        }

        return new GeoStoreState
        {
            Pending = revisions[0].Id,
            PendingReason = RecoveredPendingReason,
            Active = revisions[1].Id,
            Previous = revisions.ElementAtOrDefault(2)?.Id,
        };
    }

    public void SaveState(GeoStoreState state)
    {
        AtomicFile.WriteAllText(StatePath, JsonSerializer.Serialize(state, JsonDefaults.Options));
    }

    public bool HasRevision(string id) => File.Exists(Path.Combine(RevisionsRoot, id, ListFileName))
        && ReadRevisionMeta(id)?.Id == id;

    public void SaveRevision(byte[] content, GeoRevision meta)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(meta);
        if (HasRevision(meta.Id) && StoredListEquals(meta.Id, content))
        {
            return;
        }

        using var staged = StageRevision(content, meta);
        staged.Publish();
    }

    /// <summary>Подготовка файлов вне каталога опубликованных ревизий. Публикация занимает только переименования.</summary>
    public StagedRevision StageRevision(byte[] content, GeoRevision meta)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(meta);
        var directory = Directory.CreateDirectory(Path.Combine(_root, "staging", Guid.NewGuid().ToString("N")));
        var staged = new StagedRevision(directory.FullName, Path.Combine(RevisionsRoot, meta.Id), this);
        try
        {
            File.WriteAllBytes(Path.Combine(directory.FullName, ListFileName), content);
            File.WriteAllText(Path.Combine(directory.FullName, MetaFileName), JsonSerializer.Serialize(meta, JsonDefaults.Options));
            return staged;
        }
        catch
        {
            staged.Dispose();
            throw;
        }
    }

    private void EnsureStateBeforePublication()
    {
        // До публикации первой ревизии явно сохраняем пустое состояние. Иначе следующий запуск
        // может принять скачанный, но ещё не утверждённый список за активный.
        if (!File.Exists(StatePath)) { SaveState(RecoverState()); }
    }

    public sealed class StagedRevision : IDisposable
    {
        private readonly string _directory;
        private readonly string _target;
        private readonly GeoStore _store;

        internal StagedRevision(string directory, string target, GeoStore store) =>
            (_directory, _target, _store) = (directory, target, store);

        public void Publish()
        {
            _store.EnsureStateBeforePublication();
            if (!Directory.Exists(_target))
            {
                MoveWithRetry(_directory, _target);
                return;
            }

            // При ремонте прежний каталог и оба имени остаются доступны даже при прерывании замены.
            foreach (var file in new[] { ListFileName, MetaFileName })
            {
                FileRetry.Run(() => File.Move(Path.Combine(_directory, file), Path.Combine(_target, file), overwrite: true));
            }
        }

        public void Dispose()
        {
            try { if (Directory.Exists(_directory)) { Directory.Delete(_directory, recursive: true); } }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _store.OnCleanupError?.Invoke(ex); }
        }
    }

    /// <summary>Перенос каталога версии; занятый на миг антивирусом каталог переносится повторно.</summary>
    internal static void MoveWithRetry(string source, string destination, Action<string, string>? move = null, Action<TimeSpan>? wait = null)
    {
        move ??= Directory.Move;
        FileRetry.Run(() => move(source, destination), () => !Directory.Exists(destination), wait);
    }

    /// <summary>
    /// Сохранённый список совпадает с новым. Ревизия с удалённым или испорченным файлом списка перезаписывается:
    /// иначе загрузка того же содержимого не восстановила бы активную базу.
    /// </summary>
    private bool StoredListEquals(string id, byte[] content)
    {
        try
        {
            return File.ReadAllBytes(Path.Combine(RevisionsRoot, id, ListFileName)).AsSpan().SequenceEqual(content);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public string ReadRevisionText(string id) => File.ReadAllText(Path.Combine(RevisionsRoot, id, ListFileName));

    /// <summary>Описание версии; повреждённый файл откладывается в копию, а версия считается непригодной.</summary>
    public GeoRevision? ReadRevisionMeta(string id) => SafeFile.Load<GeoRevision?>(
        Path.Combine(RevisionsRoot, id, MetaFileName),
        text => JsonSerializer.Deserialize<GeoRevision>(text, JsonDefaults.Options),
        () => null,
        "Описание версии списка адресов было повреждено: версия не используется",
        OnCorrupt);

    /// <summary>Делает ревизию активной. Сохранённая, но не упомянутая в состоянии ревизия удаляется при следующей фиксации.</summary>
    public GeoStoreState Activate(string id, bool skipReplaced = false, bool activeDamaged = false)
    {
        if (!HasRevision(id))
        {
            throw new InvalidOperationException("Ревизия базы не найдена в хранилище.");
        }

        var state = LoadState();
        if (state.Active == id)
        {
            return state;
        }

        var skipped = skipReplaced && state.Active is not null ? AddSkipped(state.Skipped, state.Active) : state.Skipped;

        // Ожидание подтверждения снимается активацией любой ревизии: ждущая версия (крупное изменение или
        // самая свежая из восстановленных после повреждения состояния) старше только что применённой, и её
        // позднее подтверждение откатило бы список. В пропускаемые она не попадает: если источник всё ещё
        // отдаёт её, следующая проверка сравнит её с новой активной.
        var previous = activeDamaged ? state.Previous : state.Active ?? state.Previous;
        var updated = state with
        {
            Active = id,
            Previous = previous == id ? null : previous,
            Pending = null,
            PendingReason = null,
            Skipped = skipped.Where(s => s != id).ToList(),
        };
        return Commit(updated);
    }

    public GeoStoreState SetPending(string id, string reason)
    {
        return Commit(LoadState() with { Pending = id, PendingReason = reason });
    }

    public GeoStoreState RejectPending()
    {
        var state = LoadState();
        if (state.Pending is null)
        {
            return state;
        }

        return Commit(state with { Skipped = AddSkipped(state.Skipped, state.Pending), Pending = null, PendingReason = null });
    }

    /// <summary>Возврат к предыдущей базе; текущая помечается пропускаемой.</summary>
    public GeoStoreState? Rollback()
    {
        var state = LoadState();
        if (state.Previous is null || state.Active is null || !HasRevision(state.Previous))
        {
            return null;
        }

        var skipped = AddSkipped(state.Skipped, state.Active).Where(s => s != state.Previous).ToList();
        // Ожидавшая версия сравнивалась с базой до отката. Следующая проверка оценит её заново.
        return Commit(state with
        {
            Active = state.Previous, Previous = null, Skipped = skipped,
            Pending = null, PendingReason = null, LastETag = null, LastETagUrl = null,
        });
    }

    // Ранее скачанная версия могла быть пропущена: после разрешения нужен её текст, а не HTTP 304.
    public GeoStoreState ClearSkipped() => Commit(LoadState() with { Skipped = [], LastETag = null, LastETagUrl = null });

    private static List<string> AddSkipped(IReadOnlyList<string> skipped, string id)
    {
        var list = skipped.Where(s => s != id).Append(id).ToList();
        return list.Count > MaxSkipped ? list.Skip(list.Count - MaxSkipped).ToList() : list;
    }

    private GeoStoreState Commit(GeoStoreState state)
    {
        SaveState(state);
        try
        {
            RemoveUnreferenced(state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            OnCleanupError?.Invoke(ex);
        }
        return state;
    }

    private void RemoveUnreferenced(GeoStoreState state)
    {
        var staging = Path.Combine(_root, "staging");
        if (Directory.Exists(staging))
        {
            var cutoff = DateTime.UtcNow.AddDays(-1);
            foreach (var dir in new DirectoryInfo(staging).EnumerateDirectories())
            {
                if (Guid.TryParseExact(dir.Name, "N", out _) && dir.LastWriteTimeUtc < cutoff
                    && !dir.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    dir.Delete(recursive: true);
                }
            }
        }
        var keep = new HashSet<string?>(StringComparer.Ordinal) { state.Active, state.Previous, state.Pending };
        foreach (var dir in Directory.GetDirectories(RevisionsRoot))
        {
            if (!keep.Contains(Path.GetFileName(dir)))
            {
                try
                {
                    Directory.Delete(dir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Следующая фиксация состояния повторит уборку; остальные каталоги удаляем сейчас.
                    OnCleanupError?.Invoke(ex);
                }
            }
        }
    }
}
