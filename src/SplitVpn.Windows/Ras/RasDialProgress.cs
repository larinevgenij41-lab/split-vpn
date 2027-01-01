using System.Diagnostics;
using SplitVpn.Core.Settings;
using Windows.Win32.NetworkManagement.Rras;
using static Windows.Win32.NetworkManagement.Rras.RASCONNSTATE;

namespace SplitVpn.Windows.Ras;

/// <summary>Один дозвон. Обратный вызов RAS не ждёт журнал и не выделяет память под сообщения.</summary>
internal sealed class RasDialProgress(VpnProtocol protocol, TimeSpan limit)
{
    private readonly long _started = Stopwatch.GetTimestamp();
    private readonly (int State, long Milliseconds)[] _steps = new (int, long)[16];
    private int _count;
    private int _last = -1;

    public void Observe(RASCONNSTATE state)
    {
        if (Interlocked.Exchange(ref _last, (int)state) == (int)state) { return; }

        var index = Interlocked.Increment(ref _count) - 1;
        if ((uint)index < (uint)_steps.Length)
        {
            _steps[index].State = (int)state;
            // Нулевое значение означает, что запись ещё не готова.
            Volatile.Write(ref _steps[index].Milliseconds, (long)Stopwatch.GetElapsedTime(_started).TotalMilliseconds + 1);
        }
    }

    public RasDialResult TimedOut(bool cleaningUp = false)
    {
        var last = Volatile.Read(ref _last);
        var stage = cleaningUp ? "освобождение предыдущего соединения" : Stage((RASCONNSTATE)last);
        var steps = new List<string>();
        foreach (ref var step in _steps.AsSpan())
        {
            var elapsed = Volatile.Read(ref step.Milliseconds);
            if (elapsed == 0) { break; }
            steps.Add($"{step.State}@{elapsed - 1}");
        }

        if (Volatile.Read(ref _count) > _steps.Length) { steps.Add("…"); }
        var trace = $"этап={stage}, RAS@мс=[{string.Join(", ", steps)}], последнее={last}, прошло={(long)Stopwatch.GetElapsedTime(_started).TotalMilliseconds} мс";
        return new RasDialResult(false, null, RasConstants.ErrorTimeout,
            $"Истекло время ожидания {VpnProtocols.Name(protocol)} ({limit.TotalSeconds:0} с). Этап: {stage}") { TimeoutTrace = trace };
    }

    // ConnectDevice не различает переговоры IKE и создание самого туннеля.
    private string Stage(RASCONNSTATE state) => state switch
    {
        RASCS_OpenPort or RASCS_PortOpened => "открытие порта RAS",
        RASCS_ConnectDevice when protocol == VpnProtocol.L2tpIpsec => "согласование IPsec или установка туннеля L2TP",
        RASCS_ConnectDevice => "установка туннеля",
        RASCS_DeviceConnected or RASCS_AllDevicesConnected => "начало согласования PPP",
        RASCS_AuthProject or RASCS_Projected or RASCS_ApplySettings or RASCS_LogonNetwork => "настройка сетевых параметров",
        RASCS_Authenticated => "завершение подключения после проверки учётных данных",
        RASCS_Interactive or RASCS_InvokeEapUI or RASCS_PasswordExpired => "ожидание действий пользователя",
        RASCS_StartAuthentication or RASCS_ReAuthenticate or RASCS_RetryAuthentication
            or RASCS_Authenticate or RASCS_AuthNotify or RASCS_AuthRetry or RASCS_AuthCallback
            or RASCS_AuthChangePassword or RASCS_AuthLinkSpeed or RASCS_AuthAck => "проверка учётных данных",
        (RASCONNSTATE)(-1) => "ожидание первого ответа службы RAS",
        _ => $"подключение Windows (состояние RAS {(int)state})",
    };
}
