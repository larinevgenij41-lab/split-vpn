using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SplitVpn.Core.Net;
using SplitVpn.Core.Policy;

namespace SplitVpn.Core.Settings;

/// <param name="Warning">
/// Настройки прочитаны, но часть записей отброшена (повторяющиеся внутренние номера подключений или групп)
/// или оставлена неисправной (IPv4 с неоднозначными ведущими нулями, см. <see cref="LegacyIpv4"/>).
/// Исходный файл стоит сохранить до первой перезаписи и сообщить пользователю.
/// </param>
public sealed record SettingsLoadResult(AppSettings? Settings, string? Error, bool Migrated = false, string? Warning = null)
{
    public bool IsSuccess => Settings is not null;
}

public static class SettingsSerializer
{
    public static string Revision(AppSettings settings) => Convert.ToHexString(
        System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(Serialize(settings))));

    /// <summary>
    /// Текст файла настроек. Исходные значения, которых эта версия не знает (см. <see cref="UnknownSettingValues"/>),
    /// возвращаются на свои места: файл, записанный более новой версией, переживает откат без потерь.
    /// </summary>
    public static string Serialize(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (!UnknownSettingValues.HasServiceSections(settings))
        {
            return JsonSerializer.Serialize(settings, JsonDefaults.Options);
        }

        var root = JsonSerializer.SerializeToNode(settings, JsonDefaults.Options)!.AsObject();
        UnknownSettingValues.Restore(root);
        return root.ToJsonString(JsonDefaults.Options);
    }

    public static SettingsLoadResult Deserialize(string json)
    {
        try
        {
            var root = JsonNode.Parse(json) as JsonObject;
            if (root is null)
            {
                return new SettingsLoadResult(null, "Файл настроек пуст.");
            }

            var version = root["schemaVersion"]?.GetValue<int>() ?? 0;
            var migrated = false;
            string? migrationWarning = null;
            if (version is 1 or 2 && version != AppSettings.CurrentSchemaVersion)
            {
                migrationWarning = MigrateToCurrent(root, version);
                version = AppSettings.CurrentSchemaVersion;
                migrated = true;
            }

            string? futureWarning = null;
            if (version > AppSettings.CurrentSchemaVersion)
            {
                // Файл более новой версии программы (откат после обновления): известные разделы читаются по тем же
                // правилам, неизвестные поля сохраняются в Extra, неизвестные значения обезвреживаются ниже. Отбросить
                // файл значило бы потерять все подключения и правила при первом же сохранении.
                futureWarning = string.Create(CultureInfo.InvariantCulture,
                    $"Настройки записаны более новой версией программы (схема {version}, эта версия знает схему {AppSettings.CurrentSchemaVersion}): прочитано то, что эта версия понимает.");
                root["schemaVersion"] = AppSettings.CurrentSchemaVersion;
                version = AppSettings.CurrentSchemaVersion;
            }

            if (version != AppSettings.CurrentSchemaVersion)
            {
                return new SettingsLoadResult(null, string.Create(
                    CultureInfo.InvariantCulture,
                    $"Неподдерживаемая версия схемы настроек: {version}. Ожидается {AppSettings.CurrentSchemaVersion}."));
            }

            var unknown = UnknownSettingValues.Sanitize(root);
            var settings = root.Deserialize<AppSettings>(JsonDefaults.Options);
            if (settings is null)
            {
                return new SettingsLoadResult(null, "Файл настроек пуст.");
            }

            var normalized = LegacyIpv4.Canonicalize(Normalize(settings), out var ipv4Warning);
            var duplicates = DuplicateIdsWarning(normalized);
            var loaded = UnknownSettingValues.BlockTargetsOfDisabled(DropDuplicateIds(normalized), unknown);
            var unknownWarning = unknown.Count == 0 ? null
                : "Значения, неизвестные этой версии программы, обезврежены: " + string.Join("; ", unknown) + ".";
            var warnings = new[] { futureWarning, migrationWarning, unknownWarning, duplicates, ipv4Warning }.OfType<string>().ToList();
            return new SettingsLoadResult(loaded, null, migrated,
                warnings.Count == 0 ? null : string.Join(" ", warnings));
        }
        catch (JsonException ex)
        {
            return new SettingsLoadResult(null, "Файл настроек повреждён: " + ex.Message);
        }
        catch (InvalidOperationException ex)
        {
            return new SettingsLoadResult(null, "Файл настроек повреждён: " + ex.Message);
        }
        catch (FormatException ex)
        {
            // Число вне диапазона (например, «schemaVersion» больше int.MaxValue): файл повреждён, служба не падает.
            return new SettingsLoadResult(null, "Файл настроек повреждён: " + ex.Message);
        }
        catch (ArgumentException ex)
        {
            // Ключ, повторённый в файле при ручной правке: словарь узлов JSON его не принимает.
            return new SettingsLoadResult(null, "Файл настроек повреждён: " + ex.Message);
        }
    }

    /// <summary>
    /// Приводит модель к безопасному виду: «null» вместо списка, строки или вложенного раздела
    /// (чужая версия программы, ручная правка файла) заменяется значением этого поля по умолчанию —
    /// пустым списком, пустой строкой или готовым разделом; элементы-null из списков убираются.
    /// Корректные настройки нормализация не меняет: круговая сериализация даёт тот же файл.
    /// </summary>
    public static AppSettings Normalize(AppSettings? settings)
    {
        var model = settings ?? new AppSettings();
        var folders = Items(model.RoutingFolders, f => f with { Name = Text(f.Name) });
        return model with
        {
            Profiles = Items(model.Profiles, NormalizeProfile),
            Groups = Items(model.Groups, NormalizeGroup),
            NetworkRoutes = Items(model.NetworkRoutes, r => r with { Name = Text(r.Name) }),
            RoutingFolders = folders,
            // «null» вместо списка в файле: служба на нём падала бы при каждой сверке.
            TrustedAdapters = model.TrustedAdapters ?? [],
            LocalDnsSuffixes = Texts(model.LocalDnsSuffixes),
            UpstreamDns = Texts(model.UpstreamDns),
            Rules = Items(model.Rules, r => r with { Cidr = Text(r.Cidr), Target = FolderTarget(folders, r.FolderId) ?? r.Target }),
            DomainRules = Items(model.DomainRules, r => r with { Suffix = Text(r.Suffix), Target = FolderTarget(folders, r.FolderId) ?? r.Target }),
            GeoUpdate = NormalizeGeo(model.GeoUpdate),
            BypassUpdate = NormalizeBypass(model.BypassUpdate),
            AppUpdate = NormalizeAppUpdate(model.AppUpdate),
            CheckTargets = NormalizeCheckTargets(model.CheckTargets),
        };
    }

    /// <summary>
    /// Повторяющиеся идентификаторы подключений, групп и папок: остаётся первая запись. С дубликатами падает
    /// компилятор политики и путается код, который ищет запись по идентификатору. При сохранении о повторах
    /// сообщает валидатор, при загрузке — <see cref="SettingsLoadResult.Warning"/>, чтобы потеря записи не прошла молча.
    /// </summary>
    public static AppSettings DropDuplicateIds(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var profiles = settings.Profiles.DistinctBy(p => p.Id).ToList();
        var groups = settings.Groups.DistinctBy(g => g.Id).ToList();
        var folders = settings.RoutingFolders.DistinctBy(f => f.Id).ToList();
        return profiles.Count == settings.Profiles.Count && groups.Count == settings.Groups.Count && folders.Count == settings.RoutingFolders.Count
            ? settings
            : settings with { Profiles = profiles, Groups = groups, RoutingFolders = folders };
    }

    /// <summary>Что отбросит <see cref="DropDuplicateIds"/>: текст предупреждения или null, если повторов нет.</summary>
    public static string? DuplicateIdsWarning(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var profiles = settings.Profiles.GroupBy(p => p.Id).SelectMany(g => g.Skip(1)).Select(p => $"«{p.Name}»").ToList();
        var groups = settings.Groups.GroupBy(g => g.Id).SelectMany(g => g.Skip(1)).Select(g => $"«{g.Name}»").ToList();
        var folders = settings.RoutingFolders.GroupBy(f => f.Id).SelectMany(g => g.Skip(1)).Select(f => $"«{f.Name}»").ToList();
        if (profiles.Count == 0 && groups.Count == 0 && folders.Count == 0)
        {
            return null;
        }

        var parts = new List<string>();
        if (profiles.Count > 0)
        {
            parts.Add("подключения " + string.Join(", ", profiles));
        }

        if (groups.Count > 0)
        {
            parts.Add("группы " + string.Join(", ", groups));
        }

        if (folders.Count > 0)
        {
            parts.Add("папки правил " + string.Join(", ", folders));
        }

        return "В настройках повторяются внутренние номера, повторы отброшены: " + string.Join("; ", parts) + ".";
    }

    /// <summary>Один профиль без «null» в строках и разделах; см. <see cref="Normalize"/>.</summary>
    public static ConnectionProfile NormalizeProfile(ConnectionProfile profile) => profile with
    {
        Name = Text(profile.Name),
        Server = Text(profile.Server),
        UserName = Text(profile.UserName),
        Eap = NormalizeEap(profile.Eap),
        AnyConnect = NormalizeAnyConnect(profile.AnyConnect),
        SshVpn = (profile.SshVpn ?? new SshVpnSettings()) with { HostKey = Text(profile.SshVpn?.HostKey) },
        Retry = profile.Retry ?? new RetrySettings(),
    };

    private static TunnelGroupSetting NormalizeGroup(TunnelGroupSetting group) => group with
    {
        Name = Text(group.Name),
        Members = group.Members ?? [],
    };

    private static EapSettings NormalizeEap(EapSettings? eap)
    {
        var model = eap ?? new EapSettings();
        return model with
        {
            ServerNames = Text(model.ServerNames),
            TrustedRootThumbprints = Texts(model.TrustedRootThumbprints),
            ClientCertificateThumbprint = Text(model.ClientCertificateThumbprint),
        };
    }

    private static AnyConnectSettings NormalizeAnyConnect(AnyConnectSettings? anyConnect)
    {
        var model = anyConnect ?? new AnyConnectSettings();
        return model with
        {
            Group = Text(model.Group),
            ClientCertificateThumbprint = Text(model.ClientCertificateThumbprint),
            UserAgent = model.UserAgent ?? AnyConnectSettings.DefaultUserAgent,
        };
    }

    private static GeoUpdateSettings NormalizeGeo(GeoUpdateSettings? geo)
    {
        var model = geo ?? new GeoUpdateSettings();
        return model with { Mirrors = Texts(model.Mirrors) };
    }

    /// <summary>
    /// Список обхода блокировок качается из своего источника: RU-базу сюда подставить нельзя, иначе
    /// российские сети попали бы в слой, который перекрывает RU-базу. Свой адрес по-прежнему разрешён.
    /// </summary>
    private static GeoUpdateSettings NormalizeBypass(GeoUpdateSettings? bypass)
    {
        var model = NormalizeGeo(bypass ?? new GeoUpdateSettings { Source = GeoSourceKind.ReFilter });
        return model.Source == GeoSourceKind.CustomUrl ? model : model with { Source = GeoSourceKind.ReFilter };
    }

    private static AppUpdateSettings NormalizeAppUpdate(AppUpdateSettings? update)
    {
        var model = update ?? new AppUpdateSettings();
        return model with { ManifestMirrors = Texts(model.ManifestMirrors), PackageMirrors = Texts(model.PackageMirrors) };
    }

    private static CheckTargets NormalizeCheckTargets(CheckTargets? targets)
    {
        var model = targets ?? new CheckTargets();
        var defaults = new CheckTargets();
        return model with { Foreign = model.Foreign ?? defaults.Foreign, Russian = model.Russian ?? defaults.Russian };
    }

    /// <summary>
    /// Цель правила в папке — цель папки: так доска маршрутизации показывает правило и так сохраняет его
    /// интерфейс. Разошедшиеся цели (импорт, ручная правка) иначе означали бы, что интерфейс показывает
    /// «Блокировать», а служба пускает напрямую. Правило без папки или с несуществующей папкой не меняется.
    /// </summary>
    private static RouteTarget? FolderTarget(List<RoutingFolderSetting> folders, Guid? folderId) =>
        folderId is { } id ? folders.FirstOrDefault(f => f.Id == id)?.Target : null;

    private static string Text(string? value) => value ?? "";

    private static List<string> Texts(IReadOnlyList<string?>? source) =>
        source is null ? [] : source.OfType<string>().ToList();

    private static List<T> Items<T>(IReadOnlyList<T?>? source, Func<T, T> normalize)
        where T : class => source is null ? [] : source.OfType<T>().Select(normalize).ToList();

    /// <summary>
    /// Перевод старых схем на текущую.
    /// Схема 1 не знала ни протоколов, ни целей маршрутизации: её профили приводятся к SSTP с MS-CHAP v2,
    /// а активное подключение становится опорным туннелем. Схема 2 существовала в двух видах — с протоколами
    /// и с целями; распознаётся по наличию полей «activeProfileId» и «routingMode».
    /// </summary>
    /// <returns>Предупреждение о целях, заменённых блокировкой (см. <see cref="MigrateTargets"/>); null, если таких нет.</returns>
    internal static string? MigrateToCurrent(JsonObject root, int version)
    {
        ArgumentNullException.ThrowIfNull(root);
        if (version <= 1)
        {
            ResetProtocols(root);
        }

        string? warning = null;
        if (root["activeProfileId"] is not null || root["routingMode"] is not null)
        {
            warning = MigrateTargets(root);
        }

        root["schemaVersion"] = AppSettings.CurrentSchemaVersion;
        return warning;
    }

    /// <summary>Профили схемы 1: протоколов и EAP она не знала, поля из файла новой конфигурацией не считаем.</summary>
    private static void ResetProtocols(JsonObject root)
    {
        foreach (var profile in (root["profiles"] as JsonArray ?? []).OfType<JsonObject>())
        {
            profile["protocol"] = nameof(VpnProtocol.Sstp);
            profile["authMethod"] = nameof(AuthMethod.MsChapV2);
            profile["ipsecAuthentication"] = nameof(IpsecAuthentication.PreSharedKey);
            profile.Remove("eap");
        }
    }

    /// <summary>
    /// Активное подключение становится опорным туннелем, режим и действия правил — целями. Если активного
    /// подключения нет (поле пусто, не разбирается или указывает на подключение, которого нет в списке), всё, что
    /// схема 2 направляла в VPN, блокируется: правила «Vpn», RU-база в режиме «AllViaVpn» и «остальной интернет»
    /// (если подключения в файле есть). Прямой выход молча пустил бы этот трафик мимо VPN, а цель на
    /// несуществующее подключение отклоняла бы каждое сохранение.
    /// </summary>
    /// <returns>Что заблокировано — для предупреждения загрузки; null, если ничего.</returns>
    private static string? MigrateTargets(JsonObject root)
    {
        var active = root["activeProfileId"]?.GetValue<string>();
        var hasActive = Guid.TryParse(active, out var activeId);
        var profiles = (root["profiles"] as JsonArray ?? []).OfType<JsonObject>().ToList();
        var activeExists = false;
        foreach (var profile in profiles)
        {
            var isActive = hasActive && Guid.TryParse(profile["id"]?.GetValue<string>(), out var id) && id == activeId;
            activeExists |= isActive;
            profile["role"] = isActive ? nameof(ProfileRole.Primary) : nameof(ProfileRole.Off);
        }

        var tunnel = activeExists ? Target(TargetKind.Tunnel, activeId) : Target(TargetKind.Block, null);
        var blocked = new List<string>();
        var allViaVpn = string.Equals(root["routingMode"]?.GetValue<string>(), "AllViaVpn", StringComparison.OrdinalIgnoreCase);
        if (activeExists || profiles.Count > 0)
        {
            root["defaultTarget"] = tunnel.DeepClone();
            if (!activeExists)
            {
                blocked.Add("«Остальной интернет»");
            }
        }
        else
        {
            // Подключений нет вовсе: через VPN ничего не шло и идти не могло — «остальной интернет», как в новых настройках.
            root["defaultTarget"] = Target(TargetKind.Direct, null);
        }

        root["geoTarget"] = allViaVpn ? tunnel.DeepClone() : Target(TargetKind.Direct, null);
        if (allViaVpn && !activeExists)
        {
            blocked.Add("«Россия (RU-база)»");
        }

        root.Remove("activeProfileId");
        root.Remove("routingMode");

        foreach (var rule in (root["rules"] as JsonArray ?? []).OfType<JsonObject>())
        {
            var action = rule["action"]?.GetValue<string>();
            rule["target"] = action switch
            {
                "Block" => Target(TargetKind.Block, null),
                "Direct" => Target(TargetKind.Direct, null),
                _ => tunnel.DeepClone(),
            };
            if (action is not ("Block" or "Direct") && !activeExists)
            {
                blocked.Add("подсеть " + (rule["cidr"] is JsonValue cidr && cidr.TryGetValue<string>(out var text) ? text : "без адреса"));
            }

            rule.Remove("action");
        }

        if (blocked.Count == 0)
        {
            return null;
        }

        var reason = hasActive
            ? "активное подключение из прежних настроек не найдено в списке"
            : "в прежних настройках не выбрано активное подключение";
        return $"При переводе настроек на новую схему {reason}: то, что шло через VPN, теперь блокируется ({string.Join(", ", blocked)}). Выберите подключение для этих целей.";
    }

    private static JsonObject Target(TargetKind kind, Guid? tunnelId)
    {
        var node = new JsonObject { ["kind"] = kind.ToString() };
        if (tunnelId is { } id)
        {
            node["id"] = id.ToString();
        }

        return node;
    }

    public static RoutePriority EffectivePriority(RoutePriority priority, Guid? folderId, IReadOnlyList<RoutingFolderSetting>? folders)
    {
        if (priority != RoutePriority.Inherit)
        {
            return priority;
        }

        return folderId is Guid id ? folders?.FirstOrDefault(f => f.Id == id)?.Priority ?? RoutePriority.Normal : RoutePriority.Normal;
    }

    /// <summary>Разбор пользовательских правил в модель компилятора; IPv6 в v1 не поддерживается.</summary>
    public static (IReadOnlyList<UserRule> Rules, IReadOnlyList<string> Errors) ParseRules(IEnumerable<UserRuleSetting> settings, IReadOnlyList<RoutingFolderSetting>? folders = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var rules = new List<UserRule>();
        var errors = new List<string>();
        foreach (var setting in settings)
        {
            if (Ipv4Cidr.TryParse(setting.Cidr, out var cidr))
            {
                rules.Add(new UserRule(cidr, setting.Target, setting.Comment, EffectivePriority(setting.Priority, setting.FolderId, folders)));
            }
            else
            {
                errors.Add(DescribeInvalidRule(setting.Cidr));
            }
        }

        return (rules, errors);
    }

    /// <summary>
    /// Суффикс домена в каноническом виде: без пробелов и точек по краям, в нижнем регистре, Unicode — в IDNA
    /// ASCII («пример.рф» → «xn--e1afmkfd.xn--p1ai»). В запросах DNS имя приходит именно так, и правило
    /// в Unicode иначе молча не совпало бы ни с одним запросом. Не переводимое в IDNA имя остаётся как есть
    /// и отклоняется <see cref="IsValidSuffix"/>.
    /// </summary>
    public static string NormalizeSuffix(string? suffix)
    {
        var text = (suffix ?? "").Trim().Trim('.');
        if (!Ascii.IsValid(text))
        {
            try
            {
                text = new IdnMapping().GetAscii(text);
            }
            catch (ArgumentException)
            {
                // Недопустимое IDN-имя: проверка настроек покажет ошибку.
            }
        }

        return text.ToLowerInvariant();
    }

    /// <summary>
    /// Имя, годное как DNS-суффикс: сюда же попадают однословные локальные суффиксы «lan», «local». Только
    /// ASCII: Unicode после <see cref="NormalizeSuffix"/> остаётся лишь у имени, которое в IDNA не переводится.
    /// </summary>
    public static bool IsValidSuffix(string normalized) =>
        normalized.Length is > 0 and <= 253 && Ascii.IsValid(normalized) && Uri.CheckHostName(normalized) == UriHostNameType.Dns;

    /// <summary>
    /// Суффикс правила для домена: не меньше двух меток. Домен верхнего уровня целиком («com», «ru»)
    /// правилом не задаётся — под него попала бы вся зона, а каждое новое имя в ней стало бы отдельным
    /// закреплением адресов в очереди службы. Локальные DNS-суффиксы проверяются <see cref="IsValidSuffix"/>.
    /// </summary>
    public static bool IsValidDomainSuffix(string normalized) =>
        IsValidSuffix(normalized) && normalized.Contains('.', StringComparison.Ordinal);

    private static string DescribeInvalidRule(string text)
    {
        if (text.Contains(':', StringComparison.Ordinal))
        {
            return $"«{text}»: IPv6 ограничен в этой версии — правила IPv6 не поддерживаются.";
        }

        return Ipv4Cidr.HasHostBits(text)
            ? $"«{text}»: у подсети установлены биты хоста."
            : $"«{text}»: неверная IPv4-подсеть.";
    }
}
