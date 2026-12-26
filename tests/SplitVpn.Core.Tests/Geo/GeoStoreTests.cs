using System.Text;
using SplitVpn.Core.Geo;
using SplitVpn.Core.Net;

namespace SplitVpn.Core.Tests.Geo;

public sealed class GeoStoreTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "splitvpn-tests", Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_root))
        {
            Directory.Delete(_root, recursive: true);
        }
    }

    [Fact]
    public void MissingState_ReopensExistingRevision()
    {
        var store = new GeoStore(_root);
        var active = Save(store, "a");
        store.Activate(active);
        File.Delete(Path.Combine(_root, "state.json"));
        Assert.Equal(active, new GeoStore(_root).LoadState().Active);
    }

    [Theory]
    [InlineData("meta.json")]
    [InlineData("list.txt")]
    public void IncompletePreviousRevision_CannotReplaceActive(string missing)
    {
        var store = new GeoStore(_root);
        var previous = Save(store, "a");
        store.Activate(previous);
        var active = Save(store, "b");
        store.Activate(active);
        File.Delete(Path.Combine(_root, "revisions", previous, missing));
        Assert.Null(store.Rollback());
        Assert.Equal(active, store.LoadState().Active);
    }

    [Fact]
    public void Activate_KeepsPreviousAndRemovesOlderRevisions()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        var b = Save(store, "b");
        store.Activate(b);
        var c = Save(store, "c");

        var state = store.Activate(c);

        Assert.Equal(c, state.Active);
        Assert.Equal(b, state.Previous);
        Assert.False(store.HasRevision(a));
        Assert.True(store.HasRevision(b));
    }

    [Fact]
    public void Rollback_RestoresPrevious_AndSkipsReplacedRevision()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        var b = Save(store, "b");
        store.Activate(b);

        var state = store.Rollback();

        Assert.NotNull(state);
        Assert.Equal(a, state.Active);
        Assert.Null(state.Previous);
        Assert.Contains(b, state.Skipped);
        Assert.Null(store.Rollback());
    }

    [Fact]
    public void Rollback_DropsPendingComparedAgainstReplacedRevision()
    {
        var store = new GeoStore(_root);
        store.Activate(Save(store, "first"));
        store.Activate(Save(store, "second"));
        var candidate = Save(store, "held");
        store.SetPending(candidate, "изменение покрытия");
        var state = store.Rollback()!;
        Assert.Null(state.Pending);
        Assert.Null(state.PendingReason);
        Assert.DoesNotContain(candidate, state.Skipped);
        Assert.False(store.HasRevision(candidate));
    }

    [Fact]
    public void Import_SkipsReplacedRevision_AndEvaluatorHonoursSkip()
    {
        var store = new GeoStore(_root);
        var downloaded = Save(store, "downloaded");
        store.Activate(downloaded);
        var imported = Save(store, "imported");

        var state = store.Activate(imported, skipReplaced: true);
        var evaluation = GeoUpdateEvaluator.Evaluate(
            Content("downloaded"), new LoyalsoldierSource(), state, RangeSet.Empty, Info(), new GeoValidationOptions { MinV4Count = 1 });

        Assert.Equal(GeoEvaluationOutcome.Skipped, evaluation.Outcome);
    }

    [Fact]
    public void PendingRevision_CanBeRejected()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        var b = Save(store, "b");
        store.SetPending(b, "резкое изменение");

        var state = store.RejectPending();

        Assert.Null(state.Pending);
        Assert.Contains(b, state.Skipped);
        Assert.False(store.HasRevision(b));
        Assert.Empty(store.ClearSkipped().Skipped);
    }

    [Fact]
    public void State_SurvivesReload()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        store.SaveState(store.LoadState() with { LastCheckUtc = new DateTimeOffset(2026, 9, 12, 10, 0, 0, TimeSpan.Zero) });

        var reloaded = new GeoStore(_root).LoadState();

        Assert.Equal(a, reloaded.Active);
        Assert.NotNull(reloaded.LastCheckUtc);
        Assert.Equal(a, new GeoStore(_root).ReadRevisionMeta(a)?.Id);
    }

    [Fact]
    public void Evaluator_CoversOutcomes()
    {
        var store = new GeoStore(_root);
        var options = new GeoValidationOptions { MinV4Count = 1 };
        var baseText = string.Join('\n', Enumerable.Range(0, 100).Select(i => $"5.{i * 2}.0.0/16"));
        var baseBytes = Encoding.UTF8.GetBytes(baseText);
        var baseId = GeoStore.ComputeId(baseBytes);
        store.SaveRevision(baseBytes, Meta(baseId));
        var state = store.Activate(baseId);
        var active = GeoUpdateEvaluator.LoadRevision(store, baseId).V4;
        var source = new LoyalsoldierSource();

        Assert.Equal(GeoEvaluationOutcome.Unchanged, GeoUpdateEvaluator.Evaluate(baseBytes, source, state, active, Info(), options).Outcome);
        Assert.Equal(GeoEvaluationOutcome.Rejected, GeoUpdateEvaluator.Evaluate(Encoding.UTF8.GetBytes("<html>"), source, state, active, Info(), options).Outcome);

        var halved = Encoding.UTF8.GetBytes(string.Join('\n', Enumerable.Range(0, 50).Select(i => $"5.{i * 2}.0.0/16")));
        Assert.Equal(GeoEvaluationOutcome.NeedsReview, GeoUpdateEvaluator.Evaluate(halved, source, state, active, Info(), options).Outcome);
        Assert.Equal(GeoEvaluationOutcome.Accept, GeoUpdateEvaluator.Evaluate(halved, source, state, active, Info(), options, isManual: true).Outcome);

        var grown = Encoding.UTF8.GetBytes(baseText + "\n5.201.0.0/16");
        var accepted = GeoUpdateEvaluator.Evaluate(grown, source, state, active, Info(), options);
        Assert.Equal(GeoEvaluationOutcome.Accept, accepted.Outcome);
        Assert.Equal(101, accepted.Revision?.V4Count);
        Assert.Equal(1, accepted.Diff?.AddedRanges);
    }

    private static string Save(GeoStore store, string seed)
    {
        var content = Content(seed);
        var id = GeoStore.ComputeId(content);
        store.SaveRevision(content, Meta(id));
        return id;
    }

    [Fact]
    public void CleanupFailure_DoesNotFailCommittedActivation_AndIsRetried()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        var b = Save(store, "b");
        store.Activate(b);
        var c = Save(store, "c");
        using (var locked = new FileStream(Path.Combine(_root, "revisions", a, "list.txt"), FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            Assert.Equal(c, store.Activate(c).Active);
            Assert.Equal(c, store.LoadState().Active);
        }

        store.ClearSkipped();
        Assert.False(Directory.Exists(Path.Combine(_root, "revisions", a)));
    }

    [Fact]
    public void CorruptState_NewestRevisionAwaitsConfirmation_AndRevisionsAreNotDeleted()
    {
        var store = new GeoStore(_root);
        var older = SaveAt(store, "older", 1);
        var newer = SaveAt(store, "newer", 2);
        var oldest = SaveAt(store, "oldest", 0);
        var extra = SaveAt(store, "extra", -1);
        File.WriteAllText(Path.Combine(_root, "state.json"), "{ повреждено");

        var state = store.LoadState();
        store.ClearSkipped();

        // Самая свежая могла ждать подтверждения или не примениться: активной становится вторая по свежести.
        Assert.Equal(newer, state.Pending);
        Assert.Equal(GeoStore.RecoveredPendingReason, state.PendingReason);
        Assert.Equal(older, state.Active);
        Assert.Equal(oldest, state.Previous);
        Assert.Equal(older, store.LoadState().Active);
        Assert.True(store.HasRevision(newer));
        Assert.True(store.HasRevision(older));
        Assert.True(store.HasRevision(oldest));
        Assert.False(store.HasRevision(extra));

        var accepted = store.Activate(newer);

        Assert.Equal(newer, accepted.Active);
        Assert.Equal(older, accepted.Previous);
        Assert.Null(accepted.Pending);
        Assert.Null(accepted.PendingReason);
    }

    /// <summary>
    /// Восстановленное ожидание снимается активацией другой ревизии: иначе его позднее подтверждение
    /// откатило бы список к версии старше только что применённой.
    /// </summary>
    [Fact]
    public void CorruptState_RecoveredPending_IsDroppedWhenAnotherRevisionIsActivated()
    {
        var store = new GeoStore(_root);
        var older = SaveAt(store, "older", 1);
        var recovered = SaveAt(store, "recovered", 2);
        File.WriteAllText(Path.Combine(_root, "state.json"), "{ повреждено");
        Assert.Equal(recovered, store.LoadState().Pending);
        var fresh = SaveAt(store, "fresh", 3);

        var state = store.Activate(fresh);

        Assert.Equal(fresh, state.Active);
        Assert.Equal(older, state.Previous);
        Assert.Null(state.Pending);
        Assert.Null(state.PendingReason);
        Assert.Null(store.LoadState().Pending);
        Assert.False(store.HasRevision(recovered));
    }

    /// <summary>
    /// Отложенное крупное изменение после активации более новой версии устарело: подтверждение откатило бы
    /// список. Пропускаемым оно не становится — следующая проверка оценит его заново.
    /// </summary>
    [Fact]
    public void ReviewPending_IsDroppedWhenAnotherRevisionIsActivated()
    {
        var store = new GeoStore(_root);
        var a = Save(store, "a");
        store.Activate(a);
        var held = Save(store, "held");
        store.SetPending(held, "резкое изменение");
        var b = Save(store, "b");

        var state = store.Activate(b);

        Assert.Equal(b, state.Active);
        Assert.Null(state.Pending);
        Assert.Null(state.PendingReason);
        Assert.DoesNotContain(held, state.Skipped);
    }

    [Fact]
    public void CorruptState_SingleRevision_BecomesActive()
    {
        var store = new GeoStore(_root);
        var only = SaveAt(store, "only", 1);
        File.WriteAllText(Path.Combine(_root, "state.json"), "{ повреждено");

        var state = store.LoadState();

        Assert.Equal(only, state.Active);
        Assert.Null(state.Previous);
        Assert.Null(state.Pending);
    }
    private static string SaveAt(GeoStore store, string seed, int day)
    {
        var content = Content(seed);
        var id = GeoStore.ComputeId(content);
        store.SaveRevision(content, Meta(id) with { DownloadedUtc = DateTimeOffset.UnixEpoch.AddDays(day) });
        return id;
    }

    private static byte[] Content(string seed) => Encoding.UTF8.GetBytes("# " + seed + "\n5.8.0.0/16\n");

    [Fact]
    public void MoveWithRetry_TransientDenial_Succeeds()
    {
        var calls = 0;
        var waits = new List<TimeSpan>();
        GeoStore.MoveWithRetry(Path.Combine(_root, "a"), Path.Combine(_root, "b"), (_, _) =>
        {
            if (++calls < 3)
            {
                throw new UnauthorizedAccessException("занято антивирусом");
            }
        }, waits.Add);

        Assert.Equal(3, calls);
        Assert.Equal(2, waits.Count);
    }

    [Fact]
    public void MoveWithRetry_PersistentDenial_ThrowsAfterLastAttempt()
    {
        var calls = 0;
        Assert.Throws<IOException>(() => GeoStore.MoveWithRetry(Path.Combine(_root, "a"), Path.Combine(_root, "b"),
            (_, _) => { calls++; throw new IOException("Access denied", unchecked((int)0x80070005)); }, _ => { }));
        Assert.Equal(SplitVpn.Core.Settings.FileRetry.Attempts, calls);
    }

    [Theory]
    [InlineData(unchecked((int)0x80070070))] // ERROR_DISK_FULL
    [InlineData(unchecked((int)0x80070003))] // ERROR_PATH_NOT_FOUND
    public void MoveWithRetry_PermanentIoError_ThrowsWithoutWaiting(int hresult)
    {
        var calls = 0;
        var waits = 0;
        Assert.Throws<IOException>(() => GeoStore.MoveWithRetry(Path.Combine(_root, "a"), Path.Combine(_root, "b"),
            (_, _) => { calls++; throw new IOException("ошибка", hresult); }, _ => waits++));
        Assert.Equal(1, calls);
        Assert.Equal(0, waits);
    }

    [Fact]
    public void MoveWithRetry_SharingViolation_IsRetried()
    {
        var calls = 0;
        GeoStore.MoveWithRetry(Path.Combine(_root, "a"), Path.Combine(_root, "b"), (_, _) =>
        {
            if (++calls < 2)
            {
                throw new IOException("занят", unchecked((int)0x80070020));
            }
        }, _ => { });

        Assert.Equal(2, calls);
    }

    private static GeoRevision Meta(string id) => new() { Id = id, SourceId = LoyalsoldierSource.SourceId };

    private static GeoRevisionInfo Info() => new(null, DateTimeOffset.UnixEpoch, null, null);
}
