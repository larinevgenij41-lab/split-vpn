using SplitVpn.App.ViewModels;
using SplitVpn.Core.Settings;
using SplitVpn.Core.Policy;

namespace SplitVpn.App.Tests;

public sealed class RoutingReviewTests
{
    [Fact]
    public void Preview_FindsParentPriorityAndPreservesOtherSettings()
    {
        var current = new AppSettings { AutoConnect = true };
        var old = new AppSettings
        {
            DefaultTarget = RouteTarget.Blocked,
            Rules = [new() { Cidr = "1.2.0.0/16", Priority = RoutePriority.High }, new() { Cidr = "1.2.3.0/24" }],
            DomainRules = [new() { Suffix = "example.org", Priority = RoutePriority.High }, new() { Suffix = "a.example.org" }],
        };
        var next = RoutingViewModel.RoutesOnto(old, current);
        Assert.True(next.AutoConnect);
        var text = RoutingViewModel.DescribeRoutes(current, next);
        Assert.Contains("напрямую → блокировать", text);
        Assert.Contains("перекрывает 1.2.3.0/24", text);
        Assert.Contains("перекрывает a.example.org", text);
    }
}
