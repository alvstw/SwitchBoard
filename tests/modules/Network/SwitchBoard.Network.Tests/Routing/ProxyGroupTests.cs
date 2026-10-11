using SwitchBoard.Kernel.Results;
using SwitchBoard.Network.Contracts.Routing;
using SwitchBoard.Network.Domain.Routing;

namespace SwitchBoard.Network.Tests.Routing;

public sealed class ProxyGroupTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 10, 8, 0, 0, TimeSpan.Zero);

    private static ProxyName Name(string value) => ProxyName.Create(value).Value;

    private static ProxyGroup Group(ProxyGroupKind kind = ProxyGroupKind.Selector, string? selected = "tokyo") => new(
        Name("Exit"),
        kind,
        [Name("tokyo"), Name("seattle"), Name("DIRECT")],
        selected is null ? null : Name(selected));

    [Fact]
    public void Selecting_a_member_changes_the_selection_and_reports_the_change()
    {
        var group = Group();

        var change = group.Select(Name("seattle"));

        Assert.Equal(new SelectionChange(Name("Exit"), Name("tokyo"), Name("seattle")), change.Value);
        Assert.False(change.Value.IsNoOp);
        Assert.Equal(Name("seattle"), group.Selected);
        Assert.Equal(new ProxySelected("Exit", "tokyo", "seattle", Now), change.Value.ToEvent(Now));
    }

    [Fact]
    public void Selecting_the_current_member_is_a_no_op()
    {
        Assert.True(Group().Select(Name("tokyo")).Value.IsNoOp);
    }

    [Fact]
    public void A_group_with_no_selection_yet_reports_no_previous_member()
    {
        var change = Group(selected: null).Select(Name("tokyo")).Value;

        Assert.Null(change.Previous);
        Assert.False(change.IsNoOp);
        Assert.Null(change.ToEvent(Now).Previous);
    }

    [Fact]
    public void Only_a_member_can_be_selected()
    {
        var group = Group();

        var refused = group.Select(Name("paris"));

        Assert.Equal(new ProxyNotInGroupError(Name("Exit"), Name("paris")), refused.Error);
        Assert.IsAssignableFrom<BusinessRuleError>(refused.Error);
        Assert.Equal(Name("tokyo"), group.Selected);
    }

    [Fact]
    public void Member_names_are_matched_exactly()
    {
        Assert.IsType<ProxyNotInGroupError>(Group().Select(Name("Tokyo")).Error);
        Assert.IsType<ProxyNotInGroupError>(Group().Select(Name("tokyo ")).Error);
    }

    [Theory]
    [InlineData(ProxyGroupKind.Fallback)]
    [InlineData(ProxyGroupKind.UrlTest)]
    [InlineData(ProxyGroupKind.LoadBalance)]
    [InlineData(ProxyGroupKind.Relay)]
    [InlineData(ProxyGroupKind.Unknown)]
    public void Groups_that_choose_for_themselves_refuse_a_manual_selection(ProxyGroupKind kind)
    {
        var group = Group(kind);

        var refused = group.Select(Name("seattle"));

        Assert.False(group.AcceptsManualSelection);
        Assert.Equal(new ProxyGroupNotSelectableError(Name("Exit"), kind), refused.Error);
        Assert.Equal(Name("tokyo"), group.Selected);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("tab\tname")]
    [InlineData("nul\0name")]
    public void A_proxy_name_must_be_printable_and_not_blank(string? name)
    {
        Assert.IsType<InvalidValueError>(ProxyName.Create(name).Error);
    }

    [Fact]
    public void A_proxy_name_keeps_inner_and_outer_spaces_and_is_bounded()
    {
        Assert.Equal(" US West 🇺🇸 ", Name(" US West 🇺🇸 ").Value);
        Assert.True(ProxyName.Create(new string('a', ProxyNameConsts.MaxLength)).IsSuccess);
        Assert.True(ProxyName.Create(new string('a', ProxyNameConsts.MaxLength + 1)).IsFailure);
    }

    [Fact]
    public void Proxy_names_compare_ordinally()
    {
        Assert.True(Name("A").CompareTo(Name("a")) < 0);
        Assert.Equal(0, Name("tokyo").CompareTo(Name("tokyo")));
        Assert.Equal(Name("tokyo"), Name("tokyo"));
        Assert.NotEqual(Name("tokyo"), Name("Tokyo"));
    }
}
