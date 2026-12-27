using SplitVpn.Core.Settings;

namespace SplitVpn.Service.Tests;

public sealed class SettingsHistoryTests
{
    [Fact]
    public void History_KeepsTenPriorSettingsWithStableIds()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var stores = new ServiceStores(new ServicePaths(root.FullName));
            for (var i = 1; i <= 13; i++)
            {
                stores.SaveSettings(new AppSettings { AutoConnect = i % 2 == 0 });
            }
            var versions = stores.History();
            Assert.Equal(10, versions.Count);
            Assert.All(versions, v => Assert.NotNull(stores.HistoricalSettings(v.Id)));
            Assert.Null(stores.HistoricalSettings(Guid.NewGuid()));
        }
        finally { root.Delete(true); }
    }
}
