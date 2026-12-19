using System.Text.Json;
using RateMyKeyVault.Models;
using RateMyKeyVault.Services.Azure;
using static RateMyKeyVault.Services.Azure.Json;

namespace RateMyKeyVault.Services;

/// <summary>
/// Discovers key vaults via Azure Resource Graph, then (for the vaults the user picked) reads their
/// diagnostic settings through ARM and the metadata of their secrets, keys and certificates through the
/// Key Vault data plane, produces findings and rates every vault A-F.
/// Strictly read-only: nothing here ever modifies an Azure resource, and secret values are never requested.
/// </summary>
public sealed class KeyVaultDiscoveryService
{
    internal const string TypeVault = "microsoft.keyvault/vaults";
    public const string DataPlaneApiVersion = "7.4";

    private const string SummaryQuery =
        "Resources | where type =~ 'microsoft.keyvault/vaults' | summarize cnt = count() by subscriptionId";

    private const string VaultQuery =
        "Resources | where type =~ 'microsoft.keyvault/vaults' " +
        "| project id, name, type, location, resourceGroup, subscriptionId, tenantId, properties | order by name asc";

    /// <summary>How many vaults are read concurrently during a scan.</summary>
    private const int MaxParallel = 6;

    private readonly IAzureApi _azure;
    private readonly ILogger<KeyVaultDiscoveryService> _logger;

    public KeyVaultDiscoveryService(IAzureApi azure, ILogger<KeyVaultDiscoveryService> logger)
    {
        _azure = azure;
        _logger = logger;
    }

    // ── Public API ───────────────────────────────────────────────────────────

    /// <summary>Key vault counts per subscription, so the scope step can highlight the relevant ones.</summary>
    public async Task<Dictionary<string, KeyVaultSubscriptionSummary>> GetSummariesAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
    {
        var result = subscriptionIds.ToDictionary(
            id => id, id => new KeyVaultSubscriptionSummary { SubscriptionId = id }, StringComparer.OrdinalIgnoreCase);
        if (subscriptionIds.Count == 0) return result;

        var rows = await _azure.QueryResourceGraphAsync(SummaryQuery, subscriptionIds, tenantId, ct);
        foreach (var row in rows)
        {
            if (!result.TryGetValue(Str(row, "subscriptionId"), out var summary)) continue;
            summary.VaultCount += row.TryGetProperty("cnt", out var c) && c.TryGetInt32(out var n) ? n : 0;
        }
        return result;
    }

    /// <summary>Lists the key vaults in the supplied subscriptions (which must share a tenant) with their control-plane configuration.</summary>
    public async Task<List<KeyVaultInfo>> DiscoverAsync(
        IReadOnlyCollection<string> subscriptionIds, string? tenantId, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        if (subscriptionIds.Count == 0) return [];
        progress?.Report("Querying Azure Resource Graph…");
        var rows = await _azure.QueryResourceGraphAsync(VaultQuery, subscriptionIds, tenantId, ct);
        return rows.Select(ParseVault).Where(v => !string.IsNullOrEmpty(v.Id))
            .OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Full read-only assessment of the given vaults (which must share a tenant): diagnostics, inventory, findings, ratings.</summary>
    public async Task<KeyVaultScanResult> ScanAsync(
        IReadOnlyList<KeyVaultInfo> vaults, string? tenantId, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var result = new KeyVaultScanResult
        {
            Vaults = vaults.ToList(),
            SubscriptionIds = vaults.Select(v => v.SubscriptionId).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
        };
        if (vaults.Count == 0) return result;

        progress?.Report("Reading diagnostic settings…");
        await ApplyDiagnosticsAsync(result, tenantId, ct);

        progress?.Report("Listing secrets, keys and certificates…");
        await ApplyInventoryAsync(result, tenantId, progress, ct);

        progress?.Report("Rating…");
        Finalize(result);
        return result;
    }

    /// <summary>Findings + ratings. Split out so demo data and tests can reuse it on an already-populated result.</summary>
    public static void Finalize(KeyVaultScanResult result, DateTimeOffset? now = null)
    {
        result.Findings = KeyVaultFindingsBuilder.Build(result, now);
        KeyVaultRatingService.RateAll(result, now);
        result.CompletedAt = DateTime.Now;
    }

    // ── Parsing ──────────────────────────────────────────────────────────────

    internal static KeyVaultInfo ParseVault(JsonElement row)
    {
        var v = new KeyVaultInfo
        {
            Id = Str(row, "id"),
            Name = Str(row, "name"),
            ResourceGroup = Str(row, "resourceGroup"),
            SubscriptionId = Str(row, "subscriptionId"),
            Location = Str(row, "location"),
            TenantId = Str(row, "tenantId")
        };

        var props = Obj(row, "properties");
        if (props.ValueKind != JsonValueKind.Object) return v;

        v.SkuName = FirstNonEmpty(Str(Obj(props, "sku"), "name"), Str(Obj(row, "sku"), "name"));
        v.VaultUri = Str(props, "vaultUri");
        if (string.IsNullOrEmpty(v.TenantId)) v.TenantId = Str(props, "tenantId");

        v.EnableRbacAuthorization = Bool(props, "enableRbacAuthorization") == true;
        v.EnableSoftDelete = Bool(props, "enableSoftDelete");
        v.EnablePurgeProtection = Bool(props, "enablePurgeProtection") == true;
        v.SoftDeleteRetentionInDays = Int(props, "softDeleteRetentionInDays");

        v.EnabledForDeployment = Bool(props, "enabledForDeployment") == true;
        v.EnabledForDiskEncryption = Bool(props, "enabledForDiskEncryption") == true;
        v.EnabledForTemplateDeployment = Bool(props, "enabledForTemplateDeployment") == true;

        v.PublicNetworkAccess = Str(props, "publicNetworkAccess");
        var acls = Obj(props, "networkAcls");
        v.NetworkDefaultAction = Str(acls, "defaultAction");
        v.NetworkBypass = Str(acls, "bypass");
        foreach (var rule in Arr(acls, "ipRules"))
        {
            var ip = Str(rule, "value");
            if (!string.IsNullOrEmpty(ip)) v.IpRules.Add(ip);
        }
        v.VirtualNetworkRuleCount = ArrLen(acls, "virtualNetworkRules");

        foreach (var pec in Arr(props, "privateEndpointConnections"))
        {
            var pecProps = Obj(pec, "properties");
            var status = Str(Obj(pecProps, "privateLinkServiceConnectionState"), "status");
            if (!string.IsNullOrEmpty(status) && !status.Equals("Approved", StringComparison.OrdinalIgnoreCase)) continue;
            var peId = Str(Obj(pecProps, "privateEndpoint"), "id");
            var name = LastSegment(string.IsNullOrEmpty(peId) ? Str(pec, "id") : peId);
            if (!string.IsNullOrEmpty(name) && !v.PrivateEndpointNames.Contains(name, StringComparer.OrdinalIgnoreCase))
                v.PrivateEndpointNames.Add(name);
        }

        foreach (var policy in Arr(props, "accessPolicies"))
            v.AccessPolicies.Add(ParseAccessPolicy(policy));

        return v;
    }

    internal static AccessPolicyInfo ParseAccessPolicy(JsonElement policy)
    {
        var permissions = Obj(policy, "permissions");
        return new AccessPolicyInfo
        {
            ObjectId = Str(policy, "objectId"),
            TenantId = Str(policy, "tenantId"),
            ApplicationId = Str(policy, "applicationId"),
            KeyPermissions = StrArr(permissions, "keys"),
            SecretPermissions = StrArr(permissions, "secrets"),
            CertificatePermissions = StrArr(permissions, "certificates"),
            StoragePermissions = StrArr(permissions, "storage")
        };
    }

    /// <summary>Parses a data-plane list response (secrets, keys or certificates) into item metadata.</summary>
    internal static List<VaultItemInfo> ParseItems(IEnumerable<JsonElement> items, VaultItemKind kind)
    {
        var list = new List<VaultItemInfo>();
        foreach (var item in items)
        {
            var id = FirstNonEmpty(Str(item, "id"), Str(item, "kid"));
            if (string.IsNullOrEmpty(id)) continue;
            var attrs = Obj(item, "attributes");
            list.Add(new VaultItemInfo
            {
                Kind = kind,
                Id = id,
                Name = NameFromId(id),
                Enabled = Bool(attrs, "enabled") ?? true,
                Expires = Epoch(attrs, "exp"),
                NotBefore = Epoch(attrs, "nbf"),
                Created = Epoch(attrs, "created"),
                Updated = Epoch(attrs, "updated"),
                ContentType = Str(item, "contentType"),
                Managed = Bool(item, "managed") == true
            });
        }
        return list;
    }

    /// <summary>"https://kv.vault.azure.net/secrets/name[/version]" → "name".</summary>
    internal static string NameFromId(string id)
    {
        var segments = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var idx = Array.FindIndex(segments, s => s is "secrets" or "keys" or "certificates");
        return idx >= 0 && idx + 1 < segments.Length ? segments[idx + 1] : LastSegment(id);
    }

    // ── Diagnostic settings (audit logging) ──────────────────────────────────

    private async Task ApplyDiagnosticsAsync(KeyVaultScanResult result, string? tenantId, CancellationToken ct)
    {
        var failures = 0;
        await Parallel.ForEachAsync(result.Vaults, new ParallelOptions { MaxDegreeOfParallelism = MaxParallel, CancellationToken = ct },
            async (v, token) =>
            {
                try
                {
                    var settings = await _azure.GetArmListAsync(
                        $"{AzureApi.ArmBase}{v.Id}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview", tenantId, token);
                    var d = ParseDiagnosticSettings(settings);
                    v.AuditLogsEnabled = d.Enabled;
                    v.LogDestinations = d.Destinations;
                    v.LogWorkspaceIds = d.WorkspaceIds;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "Could not read diagnostic settings for {VaultId}.", v.Id);
                    v.AuditLogsEnabled = null;
                    Interlocked.Increment(ref failures);
                }
            });

        if (failures > 0)
            result.Warnings.Add($"Diagnostic settings could not be read for {failures} vault(s) — their audit logging status is shown as Unknown.");
    }

    /// <summary>What the diagnostic settings say about a vault's AuditEvent log.</summary>
    internal sealed record DiagnosticsInfo(bool Enabled, List<string> Destinations, List<string> WorkspaceIds);

    internal static DiagnosticsInfo ParseDiagnosticSettings(IEnumerable<JsonElement> settings)
    {
        var enabled = false;
        var destinations = new List<string>();
        var workspaceIds = new List<string>();

        foreach (var setting in settings)
        {
            var props = Obj(setting, "properties");
            if (props.ValueKind != JsonValueKind.Object) continue;

            var auditOn = false;
            foreach (var log in Arr(props, "logs"))
            {
                if (Bool(log, "enabled") != true) continue;
                var category = Str(log, "category");
                var group = Str(log, "categoryGroup");
                // "AuditEvent" is the category; the "audit" and "allLogs" category groups include it.
                if (category.Equals("AuditEvent", StringComparison.OrdinalIgnoreCase) ||
                    group.Equals("audit", StringComparison.OrdinalIgnoreCase) ||
                    group.Equals("allLogs", StringComparison.OrdinalIgnoreCase))
                {
                    auditOn = true;
                    break;
                }
            }
            if (!auditOn) continue;

            enabled = true;
            var workspaceId = Str(props, "workspaceId");
            if (!string.IsNullOrEmpty(workspaceId) && !workspaceIds.Contains(workspaceId, StringComparer.OrdinalIgnoreCase))
                workspaceIds.Add(workspaceId);
            AddDestination(destinations, "Log Analytics", workspaceId);
            AddDestination(destinations, "Storage", Str(props, "storageAccountId"));
            AddDestination(destinations, "Event Hub", FirstNonEmpty(Str(props, "eventHubName"), Str(props, "eventHubAuthorizationRuleId")));
            AddDestination(destinations, "Partner solution", Str(props, "marketplacePartnerId"));
        }
        return new DiagnosticsInfo(enabled, destinations.Distinct().ToList(), workspaceIds);

        static void AddDestination(List<string> list, string label, string idOrName)
        {
            if (string.IsNullOrEmpty(idOrName)) return;
            list.Add($"{label}: {LastSegment(idOrName)}");
        }
    }

    // ── Inventory (data plane, metadata only) ────────────────────────────────

    private async Task ApplyInventoryAsync(KeyVaultScanResult result, string? tenantId, IProgress<string>? progress, CancellationToken ct)
    {
        var done = 0;
        var failures = 0;
        var total = result.Vaults.Count;
        await Parallel.ForEachAsync(result.Vaults, new ParallelOptions { MaxDegreeOfParallelism = MaxParallel, CancellationToken = ct },
            async (v, token) =>
            {
                if (!await ReadInventoryAsync(v, tenantId, token)) Interlocked.Increment(ref failures);
                var n = Interlocked.Increment(ref done);
                progress?.Report($"Listing secrets, keys and certificates… ({n} of {total} vault{(total == 1 ? "" : "s")})");
            });

        if (failures > 0)
        {
            var detail = string.Join("; ", result.Vaults.Where(v => v.Inventory is null).Select(v => $"{v.Name}: {v.InventoryError}"));
            result.Warnings.Add($"Secrets, keys and certificates could not be listed for {failures} vault{(failures == 1 ? "" : "s")} ({detail}). " +
                                "These vaults are rated on their configuration alone with partial credit for hygiene — open the vault for what it means and how to fix it.");
        }
    }

    private async Task<bool> ReadInventoryAsync(KeyVaultInfo v, string? tenantId, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(v.VaultUri))
        {
            v.Inventory = null;
            v.InventoryError = "the vault URI is not known";
            v.InventoryErrorKind = InventoryErrorKind.Other;
            return false;
        }

        var baseUri = v.VaultUri.TrimEnd('/');
        try
        {
            var secrets = _azure.GetKeyVaultListAsync($"{baseUri}/secrets?api-version={DataPlaneApiVersion}", tenantId, ct);
            var keys = _azure.GetKeyVaultListAsync($"{baseUri}/keys?api-version={DataPlaneApiVersion}", tenantId, ct);
            var certificates = _azure.GetKeyVaultListAsync($"{baseUri}/certificates?api-version={DataPlaneApiVersion}", tenantId, ct);
            await Task.WhenAll(secrets, keys, certificates);

            var inventory = new KeyVaultInventory();
            inventory.Items.AddRange(ParseItems(secrets.Result, VaultItemKind.Secret));
            inventory.Items.AddRange(ParseItems(keys.Result, VaultItemKind.Key));
            inventory.Items.AddRange(ParseItems(certificates.Result, VaultItemKind.Certificate));
            v.Inventory = inventory;
            v.InventoryError = null;
            v.InventoryErrorKind = InventoryErrorKind.None;
            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var (kind, reason) = ClassifyDataPlaneError(ex);
            v.Inventory = null;
            v.InventoryError = reason;
            v.InventoryErrorKind = kind;
            // Expected in locked-down estates, so one readable line at Warning; the raw response only at Debug.
            _logger.LogWarning("Could not list the contents of key vault '{Vault}': {Reason}. {Help}", v.Name, reason, InventoryErrorHelp.HowToFix(kind));
            _logger.LogDebug(ex, "Data-plane failure for {VaultId}.", v.Id);
            return false;
        }
    }

    /// <summary>Turns a data-plane failure into a short, human reason (firewall, permissions, DNS, …).</summary>
    internal static string DescribeDataPlaneError(Exception ex) => ClassifyDataPlaneError(ex).Reason;

    internal static (InventoryErrorKind Kind, string Reason) ClassifyDataPlaneError(Exception ex)
    {
        var text = ex is AzureHttpException h ? h.Body + " " + h.Message : ex.ToString();

        if (text.Contains("ForbiddenByFirewall", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("not authorized and caller is not a trusted service", StringComparison.OrdinalIgnoreCase))
        {
            var ip = System.Text.RegularExpressions.Regex.Match(text, @"Client address:\s*([0-9a-fA-F.:]+)").Groups[1].Value;
            return (InventoryErrorKind.Firewall,
                $"the vault firewall blocks this machine's address{(string.IsNullOrEmpty(ip) ? "" : $" ({ip})")}");
        }
        if (text.Contains("ForbiddenByRbac", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("ForbiddenByPolicy", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("AccessDenied", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("does not have", StringComparison.OrdinalIgnoreCase) && text.Contains("permission", StringComparison.OrdinalIgnoreCase))
            return (InventoryErrorKind.Permission, "the signed-in identity lacks list permission (the Key Vault Reader role is enough)");
        if (ex is HttpRequestException ||
            text.Contains("No such host", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase) ||
            text.Contains("nodename nor servname", StringComparison.OrdinalIgnoreCase))
            return (InventoryErrorKind.Dns, "the vault's DNS name does not resolve from this machine (private endpoint only)");
        if (ex is AzureHttpException { StatusCode: 401 })
            return (InventoryErrorKind.Auth, "the token was rejected by the vault (check the tenant)");

        var message = ex.Message;
        return (InventoryErrorKind.Other, message.Length <= 160 ? message : message[..160] + "…");
    }
}
