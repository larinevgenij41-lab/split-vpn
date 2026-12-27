using System.IO;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using SplitVpn.Core.Settings;
using SplitVpn.Core.State;

namespace SplitVpn.App.Tests;

/// <summary>
/// Советы по ошибкам собирает служба, а кнопки рисует приложение: переименованная кнопка оставалась бы в совете под прежним
/// именем. Каждое название в кавычках сверяется с разметкой приложения.
/// </summary>
public class AdviceButtonsTests
{
    /// <summary>Не элементы программы: команды, назначения сертификатов, окна Windows, слова в переносном смысле.</summary>
    private static readonly HashSet<string> NotControls =
    [
        "истёкшим", "Server Authentication", "Проверка подлинности сервера", "certutil -addstore Root ca.crt",
        "Set-VpnConnectionIPsecConfiguration", "Сертификаты", "Управление закрытыми ключами", "Сетевых подключениях",
    ];

    /// <summary>Подпись на экране отличается от слова в совете падежом или пояснением в скобках.</summary>
    private static readonly Dictionary<string, string> Labels = new()
    {
        ["Подключениях"] = "Подключения",
        ["Диагностику"] = "Диагностика",
        ["Домен"] = "Домен (необязательно)",
    };

    [Fact]
    public void ErrorAdvice_NamesOnlyExistingControls()
    {
        var codes = Enumerable.Range(600, 351).Concat(Enumerable.Range(13800, 100)).Concat(RasErrorClassifier.KnownCodes).Select(c => (int?)c).Append(null);
        var texts = (from code in codes.Distinct()
                     from category in Enum.GetValues<ErrorCategory>()
                     from protocol in Enum.GetValues<VpnProtocol>()
                     let help = ConnectionErrorGuide.For(category, code, protocol, AuthMethod.MsChapV2, null, DateTimeOffset.UnixEpoch)
                     from text in help.Steps.Append(help.Meaning).Append(help.Summary)
                     select text).Distinct();

        Assert.Empty(Unknown(texts));
    }

    /// <summary>Отказ в пробном подключении тоже называет кнопку, но текст живёт в службе: сверяется исходный файл.</summary>
    [Fact]
    public void ProfileTestRefusal_NamesExistingButton()
    {
        var line = Assert.Single(File.ReadLines(Path.Combine(Root(), "src", "SplitVpn.Service", "Coordination", "Coordinator.ProfileTest.cs")),
            l => l.Contains("Для пробного подключения отключите VPN", StringComparison.Ordinal));

        Assert.Contains('«', line);
        Assert.Empty(Unknown([line]));
    }

    private static List<string> Unknown(IEnumerable<string> texts)
    {
        // Подпись элемента целиком: Content="…", Text="…", Header="…" и подобные. Подсказки (ToolTip) элементом не считаются.
        var views = Path.Combine(Root(), "src", "SplitVpn.App", "Views");
        var labels = Directory.EnumerateFiles(views, "*.xaml", SearchOption.AllDirectories)
            .SelectMany(file => Regex.Matches(File.ReadAllText(file), "(?:Content|Header|Text|Title)=\"([^\"{]+)\"").Select(m => m.Groups[1].Value))
            .ToHashSet(StringComparer.Ordinal);
        Assert.Contains("Повторить подключение", labels);

        return texts.SelectMany(text => Regex.Matches(text, "«([^»]+)»").Select(m => m.Groups[1].Value))
            .Distinct()
            .Where(name => !NotControls.Contains(name) && !name.StartsWith("reg add ", StringComparison.Ordinal)
                && !labels.Contains(Labels.GetValueOrDefault(name, name)))
            .ToList();
    }

    private static string Root([CallerFilePath] string path = "") => Path.GetFullPath(Path.Combine(Path.GetDirectoryName(path)!, "..", ".."));
}
