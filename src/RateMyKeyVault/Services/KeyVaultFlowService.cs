using RateMyKeyVault.Models;

namespace RateMyKeyVault.Services;

/// <summary>
/// Orchestrates the wizard's steps against either Azure or the built-in demo estate, so the UI never
/// has to know which one it is talking to.
/// </summary>
public sealed class KeyVaultFlowService
{
    private readonly SessionState _state;
    private readonly KeyVaultDiscoveryService _discovery;

    public KeyVaultFlowService(SessionState state, KeyVaultDiscoveryService discovery)
    {
        _state = state;
        _discovery = discovery;
    }

    public SessionState State => _state;
    public FlowState Flow => _state.Flow;

    public IReadOnlyList<SubscriptionInfo> Subscriptions =>
        _state.DemoMode ? DemoDataService.Subscriptions() : _state.Subscriptions;

    public string TenantName(string tenantId) =>
        _state.DemoMode ? DemoDataService.Tenants()[DemoDataService.TenantId].BestName : _state.TenantName(tenantId);

    public string SubscriptionName(string subscriptionId) =>
        Subscriptions.FirstOrDefault(s => s.SubscriptionId.Equals(subscriptionId, StringComparison.OrdinalIgnoreCase))?.DisplayName ?? subscriptionId;

    public Task LoadSubscriptionsAsync(bool force = false, CancellationToken ct = default) =>
        _state.DemoMode ? Task.CompletedTask : _state.EnsureLoadedAsync(force, ct);

    public void EnterDemoMode()
    {
        _state.DemoMode = true;
        Flow.Reset();
        Flow.SelectedSubscriptionIds.Clear();
        Flow.SelectedTenantId = DemoDataService.TenantId;
    }

    public void ExitDemoMode()
    {
        _state.DemoMode = false;
        Flow.Reset();
        Flow.SelectedSubscriptionIds.Clear();
        Flow.SelectedTenantId = null;
    }

    public Task<Dictionary<string, KeyVaultSubscriptionSummary>> GetSummariesAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default) =>
        _state.DemoMode
            ? Task.FromResult(DemoDataService.Summaries())
            : _discovery.GetSummariesAsync(subscriptionIds, tenantId, ct);

    /// <summary>Step 1 → 2: finds the key vaults in the selected subscriptions and pre-selects them all.</summary>
    public async Task<List<KeyVaultInfo>> DiscoverAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var fs = Flow;
        var ids = fs.SelectedSubscriptionIds.ToList();
        List<KeyVaultInfo> vaults;

        if (_state.DemoMode)
        {
            progress?.Report("Loading sample estate…");
            await Task.Delay(400, ct);
            vaults = DemoDataService.Discover(ids);
        }
        else
        {
            vaults = new List<KeyVaultInfo>();
            // Selections normally live in one tenant, but group defensively.
            foreach (var g in SelectedByTenant())
                vaults.AddRange(await _discovery.DiscoverAsync(g.Select(s => s.SubscriptionId).ToList(), g.Key, progress, ct));
        }

        vaults = vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
        fs.Discovered = vaults;
        fs.DiscoveryError = null;
        fs.Scan = null;
        fs.ScanError = null;
        fs.SelectedVaultIds.Clear();
        foreach (var v in vaults) fs.SelectedVaultIds.Add(v.Id);
        return vaults;
    }

    /// <summary>Step 2 → 3: rates the selected vaults.</summary>
    public async Task<KeyVaultScanResult> ScanAsync(IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var fs = Flow;
        var selected = (fs.Discovered ?? []).Where(v => fs.SelectedVaultIds.Contains(v.Id)).ToList();
        KeyVaultScanResult result;

        if (_state.DemoMode)
        {
            progress?.Report("Rating sample vaults…");
            await Task.Delay(600, ct);
            result = DemoDataService.Scan(selected.Select(v => v.Id).ToList());
        }
        else
        {
            result = new KeyVaultScanResult();
            foreach (var g in selected.GroupBy(v => TenantOf(v.SubscriptionId) ?? "", StringComparer.OrdinalIgnoreCase))
                result.Merge(await _discovery.ScanAsync(g.ToList(), string.IsNullOrEmpty(g.Key) ? fs.SelectedTenantId : g.Key, progress, ct));
            result.CompletedAt = DateTime.Now;
        }

        fs.Scan = result;
        fs.ScanError = null;
        return result;
    }

    public string? TenantOf(string subscriptionId) =>
        Subscriptions.FirstOrDefault(s => s.SubscriptionId.Equals(subscriptionId, StringComparison.OrdinalIgnoreCase))?.TenantId
        ?? Flow.SelectedTenantId;

    private IEnumerable<IGrouping<string, SubscriptionInfo>> SelectedByTenant() =>
        Subscriptions.Where(s => Flow.SelectedSubscriptionIds.Contains(s.SubscriptionId))
            .GroupBy(s => s.TenantId, StringComparer.OrdinalIgnoreCase);

    public KeyVaultReportContext ReportContext()
    {
        var fs = Flow;
        var inScope = fs.Scan?.SubscriptionIds is { Count: > 0 } scanned
            ? new HashSet<string>(scanned, StringComparer.OrdinalIgnoreCase)
            : fs.SelectedSubscriptionIds;
        var subs = Subscriptions.Where(s => inScope.Contains(s.SubscriptionId))
            .OrderBy(s => s.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
        var tenantId = subs.Select(s => s.TenantId).FirstOrDefault(t => !string.IsNullOrEmpty(t)) ?? fs.SelectedTenantId ?? "";
        var tenantName = string.IsNullOrEmpty(tenantId) ? "" : TenantName(tenantId);
        return new KeyVaultReportContext
        {
            CustomerName = tenantName,
            TenantName = tenantName,
            ReportAuthor = Environment.UserName,
            ScanDate = fs.Scan?.CompletedAt ?? DateTime.Now,
            SubscriptionLines = subs.Select(s => $"{s.DisplayName} ({s.SubscriptionId})").ToList(),
            Scan = fs.Scan
        };
    }
}
