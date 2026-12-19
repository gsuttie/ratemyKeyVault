using Bunit;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using RateMyKeyVault.Components.Shared;
using RateMyKeyVault.Models;
using RateMyKeyVault.Services;
using RateMyKeyVault.Services.Azure;
using System.Text.Json;
using Xunit;

namespace RateMyKeyVault.Tests;

/// <summary>Rendering tests for the UI components, driven by the sample estate (no Azure).</summary>
public class ComponentTests : BunitContext
{
    /// <summary>An IAzureApi that must never be called: the demo mode keeps everything local.</summary>
    private sealed class ThrowingAzureApi : IAzureApi
    {
        public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default) => throw new InvalidOperationException("Azure must not be called in demo mode");
        public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default) => throw new InvalidOperationException("Azure must not be called in demo mode");
        public Task<List<JsonElement>> GetKeyVaultListAsync(string url, string? tenantId, CancellationToken ct = default) => throw new InvalidOperationException("Azure must not be called in demo mode");
    }

    private KeyVaultFlowService Flows { get; }

    public ComponentTests()
    {
        var credential = new global::Azure.Identity.AzureCliCredential();
        Services.AddSingleton<global::Azure.Core.TokenCredential>(credential);
        Services.AddSingleton<IAzureApi, ThrowingAzureApi>();
        Services.AddSingleton(new KeyVaultDiscoveryService(new ThrowingAzureApi(), NullLogger<KeyVaultDiscoveryService>.Instance));
        Services.AddScoped(_ => new AzureSubscriptionService(credential, NullLogger<AzureSubscriptionService>.Instance));
        Services.AddScoped<SessionState>();
        Services.AddScoped<KeyVaultFlowService>();
        JSInterop.Mode = JSRuntimeMode.Loose;

        Flows = Services.GetRequiredService<KeyVaultFlowService>();
        Flows.EnterDemoMode();
    }

    private async Task DiscoverAsync()
    {
        Flows.Flow.SelectedSubscriptionIds.Add(DemoDataService.SubProd);
        Flows.Flow.SelectedSubscriptionIds.Add(DemoDataService.SubShared);
        await Flows.DiscoverAsync();
    }

    private async Task ScanAsync()
    {
        await DiscoverAsync();
        await Flows.ScanAsync();
    }

    [Fact]
    public void GradeBadge_RendersLetterAndColour()
    {
        var cut = Render<GradeBadge>(p => p.Add(x => x.Grade, "B").Add(x => x.Large, true));
        var span = cut.Find("span.grade-badge");
        Assert.Equal("B", span.TextContent);
        Assert.Contains("lg", span.ClassName);
        Assert.Contains("#7CB342", span.GetAttribute("style"));
        Assert.Contains("Good", span.GetAttribute("title"));
    }

    [Fact]
    public void StepBar_LocksLaterStepsUntilThereAreResults()
    {
        var locked = Render<StepBar>(p => p.Add(x => x.Current, "scope"));
        Assert.Equal(2, locked.FindAll("li.step.locked").Count);
        Assert.Empty(locked.FindAll("li.step a"));

        var afterDiscovery = Render<StepBar>(p => p.Add(x => x.Current, "vaults").Add(x => x.HasDiscovery, true));
        Assert.Single(afterDiscovery.FindAll("li.step.locked"));
        Assert.Contains(afterDiscovery.FindAll("li.step a"), a => a.GetAttribute("href") == "/key-vaults/scope");

        var open = Render<StepBar>(p => p.Add(x => x.Current, "grades").Add(x => x.HasDiscovery, true).Add(x => x.HasScan, true));
        Assert.Empty(open.FindAll("li.step.locked"));
        Assert.Contains(open.FindAll("li.step a"), a => a.GetAttribute("href") == "/key-vaults/vaults");
        Assert.Single(open.FindAll("li.step.active"));
    }

    [Fact]
    public void ScopeStep_DemoMode_ListsSampleSubscriptionsAndCounts()
    {
        var cut = Render<ScopeStep>();
        cut.WaitForState(() => cut.FindAll("li.sub-row").Count == 2, TimeSpan.FromSeconds(5));
        cut.WaitForAssertion(() => Assert.Contains("key vaults", cut.Find(".sub-count").TextContent), TimeSpan.FromSeconds(5));

        Assert.True(cut.Find("button.btn-primary").HasAttribute("disabled"));
        cut.FindAll("li.sub-row input")[0].Change(true);
        Assert.False(cut.Find("button.btn-primary").HasAttribute("disabled"));
        Assert.Contains("Find key vaults in 1 subscription", cut.Find("button.btn-primary").TextContent);
    }

    [Fact]
    public async Task VaultsStep_ListsDiscoveredVaults_GroupedBySubscription_AllSelected()
    {
        await DiscoverAsync();
        var cut = Render<VaultsStep>();

        Assert.Equal(7, cut.FindAll("li.sub-row").Count);
        Assert.Equal(7, cut.FindAll("li.sub-row.checked").Count);
        Assert.Equal(2, cut.FindAll("h4.group-head").Count);
        Assert.Contains("Rate 7 key vaults", cut.Find("button.btn-primary").TextContent);
        Assert.Contains("kv-contoso-dev", cut.Markup);
        Assert.Contains("Access policies", cut.Markup);

        cut.Find("button.link").Click();          // "Select all" is first; click Clear next
        cut.FindAll("button.link")[1].Click();
        Assert.True(cut.Find("button.btn-primary").HasAttribute("disabled"));
        Assert.Empty(cut.FindAll("li.sub-row.checked"));

        cut.FindAll("li.sub-row input")[0].Change(true);
        Assert.Contains("Rate 1 key vault", cut.Find("button.btn-primary").TextContent);
    }

    [Fact]
    public async Task GradesStep_ShowsOverallGradeRatingsFindingsAndVaults()
    {
        await ScanAsync();
        var cut = Render<GradesStep>();

        // The weakest vault sets the overall grade.
        Assert.Equal("F", cut.Find(".overall .grade-badge.lg").TextContent);
        Assert.Equal(7, cut.FindAll("article.rating").Count);
        Assert.Contains("kv-contoso-prod", cut.Markup);
        Assert.Contains("kv-contoso-dev", cut.Markup);

        // The weakest vault is expanded by default with its breakdown, improvements and fix-script button.
        var open = cut.Find("article.rating.open");
        Assert.Contains("kv-contoso-dev", open.TextContent);
        Assert.Contains("Score breakdown", open.TextContent);
        Assert.Contains("How to improve", open.TextContent);
        Assert.Equal(6, open.QuerySelectorAll("table.cats tr").Length);
        Assert.Contains("Fix script", open.TextContent);

        // Findings with fixes, and the vault table.
        Assert.Contains("Findings", cut.Markup);
        Assert.NotEmpty(cut.FindAll("ul.findings li"));
        Assert.Equal(7, cut.FindAll("tr.policy-row").Count);
    }

    [Fact]
    public async Task GradesStep_ExpandingFindingShowsFix_VaultRowShowsDetail_FixScriptOpens()
    {
        await ScanAsync();
        var cut = Render<GradesStep>();

        Assert.Empty(cut.FindAll(".fix"));
        cut.FindAll("ul.findings li button.link")[0].Click();
        Assert.Single(cut.FindAll(".fix"));

        Assert.Empty(cut.FindAll(".policy-detail"));
        cut.FindAll("tr.policy-row")[0].Click();
        var detail = cut.Find(".policy-detail");
        Assert.Contains("Settings", detail.TextContent);
        Assert.Contains("Secrets, keys & certificates", detail.TextContent);

        // Item list inside the open rating, then the fix script modal.
        var open = cut.Find("article.rating.open");
        Assert.Contains("item list", open.TextContent);
        cut.Find("article.rating.open button.btn").Click();
        Assert.Contains("generated by RateMyKeyVault", cut.Find("pre.script").TextContent);
        Assert.Contains("kv-contoso-dev", cut.Find("pre.script").TextContent);
    }

    [Fact]
    public async Task GradesStep_ExplainsWhyAVaultCouldNotBeListed()
    {
        await ScanAsync();
        var cut = Render<GradesStep>();

        // Expand the locked vault's rating card: the hygiene panel carries the full explanation.
        var lockedId = Flows.Flow.Scan!.Vaults.Single(v => v.Name == "kv-contoso-locked").Id;
        var row = cut.FindAll("article.rating .rating-row").Single(r => r.TextContent.Contains("kv-contoso-locked"));
        row.Click();
        var notice = cut.FindAll(".inventory-error").First();
        Assert.Contains("Not assessed — Blocked by the vault firewall", notice.TextContent);
        Assert.Contains("203.0.113.42", notice.TextContent);
        Assert.Contains("What it means:", notice.TextContent);
        Assert.Contains("How to fix:", notice.TextContent);
        Assert.Contains("add your client IP", notice.TextContent);

        // The vault table row shows the same notice, and the Grades page warning strip names the vault.
        cut.FindAll("tr.policy-row").Single(r => r.TextContent.Contains("kv-contoso-locked")).Click();
        Assert.Equal(2, cut.FindAll(".inventory-error").Count);
        Assert.Contains(cut.FindAll(".notice-warn"), n => n.TextContent.Contains("kv-contoso-locked") && n.TextContent.Contains("firewall"));
        Assert.Single(Flows.Flow.Scan.Vaults.Where(v => v.Id == lockedId));
    }

    [Fact]
    public async Task KeyVaultFlow_FallsBackToEarlierStepsWhenResultsAreMissing()
    {
        var cut = Render<KeyVaultFlow>(p => p.Add(x => x.Step, "grades"));
        Assert.Contains("1 · Choose the subscriptions", cut.Markup);

        await DiscoverAsync();
        var vaults = Render<KeyVaultFlow>(p => p.Add(x => x.Step, "grades"));
        Assert.Contains("2 · Choose the key vaults to rate", vaults.Markup);
        Assert.DoesNotContain("1 · Choose the subscriptions", vaults.Markup);

        await Flows.ScanAsync();
        var grades = Render<KeyVaultFlow>(p => p.Add(x => x.Step, "grades"));
        Assert.Contains("Findings", grades.Markup);
        Assert.DoesNotContain("1 · Choose the subscriptions", grades.Markup);
        Assert.DoesNotContain("2 · Choose the key vaults to rate", grades.Markup);
    }
}
