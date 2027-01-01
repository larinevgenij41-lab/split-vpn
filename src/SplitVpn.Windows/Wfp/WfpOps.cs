using System.Net.Sockets;
using SplitVpn.Core.Protection;
using SplitVpn.Windows.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;
using Windows.Win32.Security;

namespace SplitVpn.Windows.Wfp;

/// <summary>Ключи провайдера и sublayer. У прототипа свои ключи и несуществующая служба.</summary>
public sealed record WfpIdentity(Guid ProviderKey, Guid SubLayerKey, string Name, string ServiceName)
{
    public static WfpIdentity Product { get; } = new(
        new Guid("5e1d6b6a-3c1f-4f7e-9a4e-2b8f0c6d7a11"),
        new Guid("5e1d6b6a-3c1f-4f7e-9a4e-2b8f0c6d7a12"),
        "Раздельный VPN",
        "SplitVpn");

    /// <summary>Служба не существует: при перезагрузке BFE отключит persistent-объекты прототипа.</summary>
    public static WfpIdentity Prototype { get; } = new(
        new Guid("5e1d6b6a-3c1f-4f7e-9a4e-2b8f0c6d7a21"),
        new Guid("5e1d6b6a-3c1f-4f7e-9a4e-2b8f0c6d7a22"),
        "Раздельный VPN (прототип)",
        "SplitVpnPrototypeNoSuchService");
}

public sealed record WfpFilterInfo(ulong Id, string Name, byte Weight, bool Persistent, Guid Layer);

/// <summary>Преобразование плана фильтров в объекты WFP.</summary>
public static unsafe class WfpOps
{
    private const uint ProviderFlagPersistent = 0x00000001;
    private const uint SubLayerFlagPersistent = 0x00000001;
    private const uint ConditionFlagIsLoopback = 0x00000001;
    private const uint AlreadyExists = 0x80320009;
    private const uint NotFound = 0x80320008;
    private const uint FilterNotFound = 0x80320003;
    private const uint ProviderNotFound = 0x80320005;
    private const uint SubLayerNotFound = 0x80320007;
    private const uint InUse = 0x8032000A; // FWP_E_IN_USE
    private const int MaxDeleteAttempts = 3;
    private const uint SddlRevision1 = 1;

    /// <summary>
    /// Дескриптор безопасности «только SYSTEM» для условия ALE_USER_ID. WFP сверяет право FWP_ACTRL_MATCH_FILTER (0x1, в SDDL — CC);
    /// общие права в ACE при проверке не раскрываются, поэтому с GA условие не совпадало и разрешение «DNS службы» не действовало.
    /// </summary>
    private const string SystemOnlySddl = "O:SYD:(A;;CC;;;SY)";

    public static void EnsureProviderAndSubLayer(WfpEngine engine, WfpIdentity identity, bool persistent)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(identity);
        using var arena = new NativeArena();
        var providerKey = identity.ProviderKey;
        var provider = new FWPM_PROVIDER0
        {
            providerKey = providerKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = new PWSTR(arena.String(identity.Name)) },
            flags = persistent ? ProviderFlagPersistent : 0,
            serviceName = new PWSTR(arena.String(identity.ServiceName)),
        };
        IgnoreExists(PInvoke.FwpmProviderAdd0(engine.Handle, &provider, default), "FwpmProviderAdd0");

        var subLayer = new FWPM_SUBLAYER0
        {
            subLayerKey = identity.SubLayerKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = new PWSTR(arena.String(identity.Name)) },
            flags = persistent ? SubLayerFlagPersistent : 0,
            providerKey = &providerKey,
            weight = 0xFFFF,
        };
        IgnoreExists(PInvoke.FwpmSubLayerAdd0(engine.Handle, &subLayer, default), "FwpmSubLayerAdd0");
    }

    /// <summary>Добавляет фильтры на все слои семейства; возвращает идентификаторы для последующего удаления группы.</summary>
    public static IReadOnlyList<ulong> AddFilters(WfpEngine engine, WfpIdentity identity, IEnumerable<FilterSpec> specs, bool persistent, bool indexed = false, Action? progress = null)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(specs);
        var ids = new List<ulong>();
        using var cache = new ConditionCache();
        foreach (var spec in specs)
        {
            foreach (var layer in LayersOf(spec))
            {
                ids.Add(AddFilter(engine, identity, spec, layer, persistent, indexed, cache));
                progress?.Invoke();
            }
        }

        return ids;
    }

    /// <summary>
    /// Фильтр с таким идентификатором есть в BFE. Точечный запрос: перечисление всех фильтров системы
    /// стоит около 300 мс на 25 тыс. фильтров, и почти всё это время уходит на снимок внутри BFE.
    /// </summary>
    public static bool FilterExists(WfpEngine engine, ulong id)
    {
        ArgumentNullException.ThrowIfNull(engine);
        FWPM_FILTER0* filter = null;
        var code = PInvoke.FwpmFilterGetById0(engine.Handle, id, &filter);
        if (code is NotFound or FilterNotFound)
        {
            return false;
        }

        NativeCallException.ThrowIfFailed(code, "FwpmFilterGetById0");
        var memory = (void*)filter;
        PInvoke.FwpmFreeMemory0(&memory);
        return true;
    }

    public static void DeleteFilters(WfpEngine engine, IEnumerable<ulong> ids, Action? progress = null)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(ids);
        foreach (var id in ids)
        {
            var code = PInvoke.FwpmFilterDeleteById0(engine.Handle, id);
            if (code is not 0 and not NotFound and not FilterNotFound)
            {
                throw new NativeCallException("FwpmFilterDeleteById0", code);
            }
            progress?.Invoke();
        }
    }

    public static IReadOnlyList<WfpFilterInfo> ListFilters(WfpEngine engine, WfpIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(identity);
        var result = new List<WfpFilterInfo>();
        foreach (var layer in AllLayers)
        {
            ListLayerFilters(engine, identity.ProviderKey, layer, result);
        }

        return result;
    }

    /// <summary>
    /// Все фильтры программы, найденные без отбора по слою: перечисляются все фильтры системы, свои узнаются
    /// по провайдеру или по sublayer. Медленнее <see cref="ListFilters"/> (снимок всех фильтров BFE), зато не зависит
    /// от списка слоёв и от шаблона перечисления. В 0.17.2 шаблон без слоя не возвращал ни одного фильтра:
    /// служба и «Восстановить сеть» не видели своих фильтров, и блокировка трафика оставалась в системе.
    /// Этим перечислением очистка проверяет себя и добирает то, что быстрое перечисление пропустило.
    /// </summary>
    public static IReadOnlyList<WfpFilterInfo> ListFiltersEverywhere(WfpEngine engine, WfpIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(identity);
        var result = new List<WfpFilterInfo>();
        EnumerateFilters(engine, null, identity.ProviderKey, identity.SubLayerKey, result);
        return result;
    }

    private static void ListLayerFilters(WfpEngine engine, Guid provider, Guid layer, List<WfpFilterInfo> result)
    {
        const uint includeBootTimeAndDisabled = 0x08 | 0x10;
        var template = new FWPM_FILTER_ENUM_TEMPLATE0 { providerKey = &provider, layerKey = layer, actionMask = uint.MaxValue, flags = includeBootTimeAndDisabled };
        EnumerateFilters(engine, &template, provider, null, result);
    }

    private static void EnumerateFilters(WfpEngine engine, FWPM_FILTER_ENUM_TEMPLATE0* template, Guid provider, Guid? subLayer, List<WfpFilterInfo> result)
    {
        FWPM_FILTER_ENUM_HANDLE enumHandle;
        NativeCallException.ThrowIfFailed(PInvoke.FwpmFilterCreateEnumHandle0(engine.Handle, template, &enumHandle), "FwpmFilterCreateEnumHandle0");
        FWPM_FILTER0** entries = null;
        try
        {
            uint count;
            NativeCallException.ThrowIfFailed(PInvoke.FwpmFilterEnum0(engine.Handle, enumHandle, uint.MaxValue, &entries, &count), "FwpmFilterEnum0");
            for (var i = 0; i < count; i++)
            {
                var filter = entries[i];
                if ((filter->providerKey != null && *filter->providerKey == provider) || (subLayer is { } own && filter->subLayerKey == own))
                {
                    result.Add(new WfpFilterInfo(
                        filter->filterId,
                        filter->displayData.name.ToString() ?? "",
                        filter->weight.type == FWP_DATA_TYPE.FWP_UINT8 ? filter->weight.uint8 : (byte)0,
                        (filter->flags & FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT) != 0,
                        filter->layerKey));
                }
            }
        }
        finally
        {
            var memory = (void*)entries;
            PInvoke.FwpmFreeMemory0(&memory);
            _ = PInvoke.FwpmFilterDestroyEnumHandle0(engine.Handle, enumHandle);
        }
    }

    /// <summary>
    /// Удаляет все фильтры провайдера, его sublayer и самого провайдера. Идемпотентно. Перечисление идёт
    /// внутри той же транзакции: фильтр, добавленный между перечислением и удалением, держал бы sublayer
    /// (FWP_E_IN_USE) и откатывал бы всё удаление. Если его всё же добавила другая сессия — попытка повторяется.
    /// Если sublayer или провайдера держит чужой объект (фильтр или callout другой программы в нашем sublayer),
    /// после последней попытки удаляются хотя бы наши фильтры: без них оставшиеся sublayer и провайдер трафик
    /// не задерживают, а с ними «Восстановить сеть» не снимала бы и блокировку всего трафика.
    /// Первая попытка перечисляет фильтры быстро, по слоям. Если sublayer после неё занят, быстрое перечисление
    /// могло пропустить свои же фильтры: дальше они ищутся среди всех фильтров системы.
    /// </summary>
    public static int DeleteAll(WfpEngine engine, WfpIdentity identity, Action<int, int>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(identity);
        for (var attempt = 1; ; attempt++)
        {
            var everywhere = attempt > 1;
            try
            {
                var removed = 0;
                engine.InTransaction(e =>
                {
                    removed = DeleteOwnFilters(e, identity, progress, everywhere);
                    var subLayerKey = identity.SubLayerKey;
                    IgnoreNotFound(PInvoke.FwpmSubLayerDeleteByKey0(e.Handle, &subLayerKey), "FwpmSubLayerDeleteByKey0");
                    var providerKey = identity.ProviderKey;
                    IgnoreNotFound(PInvoke.FwpmProviderDeleteByKey0(e.Handle, &providerKey), "FwpmProviderDeleteByKey0");
                });
                return removed;
            }
            catch (NativeCallException ex) when (ex.Code == InUse && attempt < MaxDeleteAttempts)
            {
                // Объект провайдера занят: чужой сессией или своим фильтром, которого не нашло быстрое
                // перечисление. Транзакция откатилась, повторяем с перечислением всех фильтров системы.
            }
            catch (NativeCallException ex) when (ex.Code == InUse)
            {
                var removed = 0;
                engine.InTransaction(e => removed = DeleteOwnFilters(e, identity, progress, everywhere: true));
                return removed;
            }
        }
    }

    private static int DeleteOwnFilters(WfpEngine engine, WfpIdentity identity, Action<int, int>? progress, bool everywhere)
    {
        var filters = everywhere ? ListFiltersEverywhere(engine, identity) : ListFilters(engine, identity);
        var completed = 0;
        progress?.Invoke(0, filters.Count);
        DeleteFilters(engine, filters.Select(f => f.Id), () => progress?.Invoke(++completed, filters.Count));
        return filters.Count;
    }

    private static ulong AddFilter(WfpEngine engine, WfpIdentity identity, FilterSpec spec, Guid layer, bool persistent, bool indexed, ConditionCache cache)
    {
        using var arena = new NativeArena();
        var providerKey = identity.ProviderKey;
        var expanded = ExpandConditions(spec.Conditions);
        var count = expanded.Count;
        var conditions = arena.Alloc<FWPM_FILTER_CONDITION0>(Math.Max(count, 1));
        for (var index = 0; index < count; index++)
        {
            conditions[index] = BuildCondition(expanded[index], arena, cache);
        }

        var flags = persistent ? FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_PERSISTENT : FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_NONE;
        // Индекс WFP документирован для одиночных условий; для цепочки «или» флаг не ставится.
        if (indexed && count == spec.Conditions.Count)
        {
            flags |= FWPM_FILTER_FLAGS.FWPM_FILTER_FLAG_INDEXED;
        }

        var filter = new FWPM_FILTER0
        {
            displayData = new FWPM_DISPLAY_DATA0 { name = new PWSTR(arena.String(spec.Name)) },
            flags = flags,
            providerKey = &providerKey,
            layerKey = layer,
            subLayerKey = identity.SubLayerKey,
            numFilterConditions = (uint)count,
            filterCondition = count == 0 ? null : conditions,
        };
        filter.weight.type = FWP_DATA_TYPE.FWP_UINT8;
        filter.weight.uint8 = spec.Weight;
        filter.action.type = spec.Action == FilterAction.Permit ? FWP_ACTION_TYPE.FWP_ACTION_PERMIT : FWP_ACTION_TYPE.FWP_ACTION_BLOCK;

        ulong id;
        var code = PInvoke.FwpmFilterAdd0(engine.Handle, &filter, default, &id);
        NativeCallException.ThrowIfFailed(code, "FwpmFilterAdd0 «" + spec.Name + "»");
        return id;
    }

    /// <summary>
    /// Условия фильтра в том виде, в каком они уходят в WFP: условие «любой из диапазонов» разворачивается в подряд идущие
    /// условия одного поля (по одному <see cref="RemoteRangeV4"/> на диапазон, в том же порядке) - WFP объединяет их
    /// через «или»; остальные условия - как есть.
    /// </summary>
    internal static List<FilterCondition> ExpandConditions(IReadOnlyList<FilterCondition> conditions)
    {
        var expanded = new List<FilterCondition>(conditions.Sum(c => c is RemoteRangesV4 set ? set.Ranges.Count : 1));
        foreach (var condition in conditions)
        {
            if (condition is RemoteRangesV4 set)
            {
                foreach (var range in set.Ranges)
                {
                    expanded.Add(new RemoteRangeV4(range.Start, range.End));
                }
            }
            else
            {
                expanded.Add(condition);
            }
        }

        return expanded;
    }

    internal static FWPM_FILTER_CONDITION0 BuildCondition(FilterCondition condition, NativeArena arena, ConditionCache cache) => condition switch
    {
        LoopbackCondition => Uint32(PInvoke.FWPM_CONDITION_FLAGS, FWP_MATCH_TYPE.FWP_MATCH_FLAGS_ALL_SET, ConditionFlagIsLoopback),
        RemoteRangeV4 r when r.Start == r.End => Uint32(PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_TYPE.FWP_MATCH_EQUAL, r.Start),
        RemoteRangeV4 r => Range32(PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS, r.Start, r.End, arena),
        RemoteAddressNotV4 n => Uint32(PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_TYPE.FWP_MATCH_NOT_EQUAL, n.Address),
        RemotePrefixV6 p => PrefixV6(p, arena),
        RemotePortCondition p => Uint16(PInvoke.FWPM_CONDITION_IP_REMOTE_PORT, p.Port, p.NotEqual),
        LocalPortRange p when p.Low == p.High => Uint16(PInvoke.FWPM_CONDITION_IP_LOCAL_PORT, p.Low),
        LocalPortRange p => Range16(PInvoke.FWPM_CONDITION_IP_LOCAL_PORT, p.Low, p.High, arena),
        ProtocolCondition p => Uint8(PInvoke.FWPM_CONDITION_IP_PROTOCOL, p.Protocol, p.NotEqual),
        LocalInterfaceCondition i => Interface(i, arena),
        AppIdCondition a => Blob(PInvoke.FWPM_CONDITION_ALE_APP_ID, FWP_DATA_TYPE.FWP_BYTE_BLOB_TYPE, cache.AppId(a.ExecutablePath)),
        LocalSystemUserCondition => Blob(PInvoke.FWPM_CONDITION_ALE_USER_ID, FWP_DATA_TYPE.FWP_SECURITY_DESCRIPTOR_TYPE, cache.SystemOnlyDescriptor()),
        _ => throw new NotSupportedException("Неизвестное условие фильтра: " + condition.GetType().Name),
    };

    private static FWPM_FILTER_CONDITION0 Uint32(Guid field, FWP_MATCH_TYPE match, uint value)
    {
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = match };
        condition.conditionValue.type = FWP_DATA_TYPE.FWP_UINT32;
        condition.conditionValue.uint32 = value;
        return condition;
    }

    private static FWPM_FILTER_CONDITION0 Uint16(Guid field, ushort value, bool notEqual = false)
    {
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = notEqual ? FWP_MATCH_TYPE.FWP_MATCH_NOT_EQUAL : FWP_MATCH_TYPE.FWP_MATCH_EQUAL };
        condition.conditionValue.type = FWP_DATA_TYPE.FWP_UINT16;
        condition.conditionValue.uint16 = value;
        return condition;
    }

    private static FWPM_FILTER_CONDITION0 Uint8(Guid field, byte value, bool notEqual = false)
    {
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = notEqual ? FWP_MATCH_TYPE.FWP_MATCH_NOT_EQUAL : FWP_MATCH_TYPE.FWP_MATCH_EQUAL };
        condition.conditionValue.type = FWP_DATA_TYPE.FWP_UINT8;
        condition.conditionValue.uint8 = value;
        return condition;
    }

    private static FWPM_FILTER_CONDITION0 Range32(Guid field, uint low, uint high, NativeArena arena)
    {
        var range = arena.Alloc<FWP_RANGE0>();
        range->valueLow.type = FWP_DATA_TYPE.FWP_UINT32;
        range->valueLow.uint32 = low;
        range->valueHigh.type = FWP_DATA_TYPE.FWP_UINT32;
        range->valueHigh.uint32 = high;
        return RangeCondition(field, range);
    }

    private static FWPM_FILTER_CONDITION0 Range16(Guid field, ushort low, ushort high, NativeArena arena)
    {
        var range = arena.Alloc<FWP_RANGE0>();
        range->valueLow.type = FWP_DATA_TYPE.FWP_UINT16;
        range->valueLow.uint16 = low;
        range->valueHigh.type = FWP_DATA_TYPE.FWP_UINT16;
        range->valueHigh.uint16 = high;
        return RangeCondition(field, range);
    }

    private static FWPM_FILTER_CONDITION0 RangeCondition(Guid field, FWP_RANGE0* range)
    {
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = FWP_MATCH_TYPE.FWP_MATCH_RANGE };
        condition.conditionValue.type = FWP_DATA_TYPE.FWP_RANGE_TYPE;
        condition.conditionValue.rangeValue = range;
        return condition;
    }

    private static FWPM_FILTER_CONDITION0 PrefixV6(RemotePrefixV6 prefix, NativeArena arena)
    {
        if (prefix.Network.BaseAddress.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException("Ожидается IPv6-сеть.", nameof(prefix));
        }

        var mask = arena.Alloc<FWP_V6_ADDR_AND_MASK>();
        prefix.Network.BaseAddress.TryWriteBytes(mask->addr.AsSpan(), out _);
        mask->prefixLength = (byte)prefix.Network.PrefixLength;
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = PInvoke.FWPM_CONDITION_IP_REMOTE_ADDRESS, matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL };
        condition.conditionValue.type = FWP_DATA_TYPE.FWP_V6_ADDR_MASK;
        condition.conditionValue.v6AddrMask = mask;
        return condition;
    }

    private static FWPM_FILTER_CONDITION0 Interface(LocalInterfaceCondition condition, NativeArena arena)
    {
        var result = new FWPM_FILTER_CONDITION0
        {
            fieldKey = PInvoke.FWPM_CONDITION_IP_LOCAL_INTERFACE,
            matchType = condition.NotEqual ? FWP_MATCH_TYPE.FWP_MATCH_NOT_EQUAL : FWP_MATCH_TYPE.FWP_MATCH_EQUAL,
        };
        result.conditionValue.type = FWP_DATA_TYPE.FWP_UINT64;
        result.conditionValue.uint64 = arena.Value(condition.Luid);
        return result;
    }

    private static FWPM_FILTER_CONDITION0 Blob(Guid field, FWP_DATA_TYPE type, FWP_BYTE_BLOB* blob)
    {
        var condition = new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = FWP_MATCH_TYPE.FWP_MATCH_EQUAL };
        condition.conditionValue.type = type;
        condition.conditionValue.byteBlob = blob;
        return condition;
    }

    private static readonly Guid[] LayersV4 = [PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V4, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4];
    private static readonly Guid[] LayersV6 = [PInvoke.FWPM_LAYER_ALE_AUTH_CONNECT_V6, PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6];
    private static readonly Guid[] LayersBoth = [.. LayersV4, .. LayersV6];

    private static readonly Guid[] Forwarded = [PInvoke.FWPM_LAYER_IPFORWARD_V4, PInvoke.FWPM_LAYER_IPFORWARD_V6];
    private static readonly Guid[] AllLayers = [.. LayersBoth, .. Forwarded];
    private static readonly Guid[] InboundV4 = [PInvoke.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4];

    internal static IReadOnlyList<Guid> LayersOf(FilterSpec spec) => (spec.Family, spec.InboundOnly) switch
    {
        (FilterFamily.V4, false) => LayersV4,
        (FilterFamily.V6, false) => LayersV6,
        (FilterFamily.Both, false) => LayersBoth,
        (FilterFamily.Forwarded, false) => Forwarded,
        (FilterFamily.V4, true) => InboundV4,
        _ => throw new ArgumentOutOfRangeException(nameof(spec)),
    };

    private static void IgnoreExists(uint code, string operation)
    {
        if (code is not 0 and not AlreadyExists)
        {
            throw new NativeCallException(operation, code);
        }
    }

    private static void IgnoreNotFound(uint code, string operation)
    {
        if (code is not 0 and not NotFound and not ProviderNotFound and not SubLayerNotFound)
        {
            throw new NativeCallException(operation, code);
        }
    }

    /// <summary>App-id и дескриптор безопасности выделяются один раз на пакет фильтров.</summary>
    internal sealed class ConditionCache : IDisposable
    {
        private readonly Dictionary<string, nint> _appIds = new(StringComparer.OrdinalIgnoreCase);
        private readonly NativeArena _arena = new();
        private FWP_BYTE_BLOB* _systemDescriptor;

        public FWP_BYTE_BLOB* AppId(string path)
        {
            if (_appIds.TryGetValue(path, out var existing))
            {
                return (FWP_BYTE_BLOB*)existing;
            }

            var address = ReadAppId(path);
            _appIds[path] = address;
            _arena.OnDispose(() =>
            {
                var memory = (void*)address;
                PInvoke.FwpmFreeMemory0(&memory);
            });
            return (FWP_BYTE_BLOB*)address;
        }

        public FWP_BYTE_BLOB* SystemOnlyDescriptor()
        {
            if (_systemDescriptor != null)
            {
                return _systemDescriptor;
            }

            if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(SystemOnlySddl, SddlRevision1, out var descriptor, out var size))
            {
                throw new NativeCallException("ConvertStringSecurityDescriptorToSecurityDescriptor", (uint)System.Runtime.InteropServices.Marshal.GetLastPInvokeError());
            }

            _arena.OnDispose(() => PInvoke.LocalFree(new HLOCAL((void*)descriptor.Value)));
            _systemDescriptor = _arena.Alloc<FWP_BYTE_BLOB>();
            _systemDescriptor->size = size;
            _systemDescriptor->data = (byte*)descriptor.Value;
            return _systemDescriptor;
        }

        public void Dispose() => _arena.Dispose();

        private static nint ReadAppId(string path)
        {
            FWP_BYTE_BLOB* blob;
            fixed (char* p = path)
            {
                NativeCallException.ThrowIfFailed(PInvoke.FwpmGetAppIdFromFileName0(new PCWSTR(p), &blob), "FwpmGetAppIdFromFileName0");
            }

            return (nint)blob;
        }
    }
}
