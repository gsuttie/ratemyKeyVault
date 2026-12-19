using RateMyKeyVault.Models;

namespace RateMyKeyVault.Services;

/// <summary>
/// A realistic sample estate so the app can be explored (and tested end to end) without Azure
/// credentials. Every grade band from A to F appears somewhere.
/// </summary>
public static class DemoDataService
{
    public const string TenantId = "00000000-0000-0000-0000-00000000demo";
    public const string SubProd = "11111111-1111-1111-1111-111111111111";
    public const string SubShared = "22222222-2222-2222-2222-222222222222";

    public static List<SubscriptionInfo> Subscriptions() =>
    [
        new() { SubscriptionId = SubProd, DisplayName = "Contoso Production", State = "Enabled", TenantId = TenantId },
        new() { SubscriptionId = SubShared, DisplayName = "Contoso Shared Services", State = "Enabled", TenantId = TenantId },
    ];

    public static Dictionary<string, TenantInfo> Tenants() => new(StringComparer.OrdinalIgnoreCase)
    {
        [TenantId] = new TenantInfo { TenantId = TenantId, DisplayName = "Contoso Ltd (demo)", DefaultDomain = "contoso.onmicrosoft.com" }
    };

    public static Dictionary<string, KeyVaultSubscriptionSummary> Summaries() => new(StringComparer.OrdinalIgnoreCase)
    {
        [SubProd] = new() { SubscriptionId = SubProd, VaultCount = 4 },
        [SubShared] = new() { SubscriptionId = SubShared, VaultCount = 3 },
    };

    private static string VaultId(string sub, string rg, string name) =>
        $"/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{name}";

    private static readonly string LawProdId =
        $"/subscriptions/{SubProd}/resourceGroups/rg-monitoring/providers/Microsoft.OperationalInsights/workspaces/law-contoso-prod";

    /// <summary>Step 1 → 2: the vaults in the chosen subscriptions.</summary>
    public static List<KeyVaultInfo> Discover(IReadOnlyCollection<string> subscriptionIds)
    {
        var subs = new HashSet<string>(subscriptionIds, StringComparer.OrdinalIgnoreCase);
        return Vaults().Where(v => subs.Contains(v.SubscriptionId)).OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Step 2 → 3: a rated result for the chosen vaults.</summary>
    public static KeyVaultScanResult Scan(IReadOnlyCollection<string> vaultIds)
    {
        var ids = new HashSet<string>(vaultIds, StringComparer.OrdinalIgnoreCase);
        var result = new KeyVaultScanResult { Vaults = Vaults().Where(v => ids.Contains(v.Id)).ToList() };
        result.SubscriptionIds = result.Vaults.Select(v => v.SubscriptionId).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        // Same warning the live scan raises, so the sample estate shows how an unreachable vault is reported.
        var unreadable = result.Vaults.Where(v => v.Inventory is null).ToList();
        if (unreadable.Count > 0)
            result.Warnings.Add($"Secrets, keys and certificates could not be listed for {unreadable.Count} vault{(unreadable.Count == 1 ? "" : "s")} " +
                                $"({string.Join("; ", unreadable.Select(v => $"{v.Name}: {v.InventoryError}"))}). " +
                                "These vaults are rated on their configuration alone with partial credit for hygiene — open the vault for what it means and how to fix it.");
        KeyVaultDiscoveryService.Finalize(result);
        return result;
    }

    // ── The estate ───────────────────────────────────────────────────────────

    public static List<KeyVaultInfo> Vaults()
    {
        var now = DateTimeOffset.UtcNow;
        var list = new List<KeyVaultInfo>();

        // 1. Platform vault, everything right → A (100)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubProd, "rg-platform-prod", "kv-contoso-prod"), Name = "kv-contoso-prod", ResourceGroup = "rg-platform-prod",
            SubscriptionId = SubProd, Location = "westeurope", SkuName = "premium", VaultUri = "https://kv-contoso-prod.vault.azure.net/",
            EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true, SoftDeleteRetentionInDays = 90,
            PublicNetworkAccess = "Disabled", NetworkDefaultAction = "Deny", NetworkBypass = "AzureServices",
            PrivateEndpointNames = ["pe-kv-contoso-prod"],
            AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId],
            Inventory = Inventory(
                Secret("sql-connection-string", now.AddDays(120)),
                Secret("storage-sas", now.AddDays(200)),
                Secret("servicebus-key", now.AddDays(300)),
                Key("cmk-sql-tde", now.AddDays(400)),
                Cert("www-contoso-com", now.AddDays(250)),
                Managed(VaultItemKind.Key, "www-contoso-com", now.AddDays(250)),
                Managed(VaultItemKind.Secret, "www-contoso-com", now.AddDays(250)))
        });

        // 2. Vault that cannot be read from here (firewall) — still A on configuration alone (92)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubProd, "rg-platform-prod", "kv-contoso-locked"), Name = "kv-contoso-locked", ResourceGroup = "rg-platform-prod",
            SubscriptionId = SubProd, Location = "westeurope", SkuName = "standard", VaultUri = "https://kv-contoso-locked.vault.azure.net/",
            EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true, SoftDeleteRetentionInDays = 90,
            PublicNetworkAccess = "Disabled", NetworkDefaultAction = "Deny", NetworkBypass = "None",
            PrivateEndpointNames = ["pe-kv-contoso-locked"],
            AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId],
            Inventory = null, InventoryError = "the vault firewall blocks this machine's address (203.0.113.42)", InventoryErrorKind = InventoryErrorKind.Firewall
        });

        // 3. Application vault: firewall but no private endpoint, no purge protection, a secret about to expire → B (77)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubProd, "rg-app-prod", "kv-contoso-app"), Name = "kv-contoso-app", ResourceGroup = "rg-app-prod",
            SubscriptionId = SubProd, Location = "westeurope", SkuName = "standard", VaultUri = "https://kv-contoso-app.vault.azure.net/",
            EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = false, SoftDeleteRetentionInDays = 90,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Deny", NetworkBypass = "AzureServices",
            IpRules = ["203.0.113.0/24", "198.51.100.17/32"], VirtualNetworkRuleCount = 1,
            AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId],
            Inventory = Inventory(
                Secret("api-client-secret", now.AddDays(12)),
                Secret("redis-password", now.AddDays(90)),
                Secret("smtp-password", now.AddDays(150)),
                Secret("webhook-signing-key", now.AddDays(365)),
                Secret("old-api-key", now.AddDays(-40), enabled: false))
        });

        // 4. Data vault: well protected but open to the internet → capped at C (79 points)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubProd, "rg-data-prod", "kv-contoso-data"), Name = "kv-contoso-data", ResourceGroup = "rg-data-prod",
            SubscriptionId = SubProd, Location = "northeurope", SkuName = "standard", VaultUri = "https://kv-contoso-data.vault.azure.net/",
            EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true, SoftDeleteRetentionInDays = 90,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Allow", NetworkBypass = "AzureServices",
            AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law-contoso-prod"], LogWorkspaceIds = [LawProdId],
            Inventory = Inventory(
                Secret("datalake-key", now.AddDays(180)),
                Secret("synapse-sql-admin", now.AddDays(210)),
                Key("cmk-datalake", now.AddDays(500)))
        });

        // 5. Shared services: access policies (two over-permissive), firewall + private endpoint, storage-only logs, short retention → D (47)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubShared, "rg-shared", "kv-contoso-shared"), Name = "kv-contoso-shared", ResourceGroup = "rg-shared",
            SubscriptionId = SubShared, Location = "westeurope", SkuName = "standard", VaultUri = "https://kv-contoso-shared.vault.azure.net/",
            EnableRbacAuthorization = false, EnableSoftDelete = true, EnablePurgeProtection = false, SoftDeleteRetentionInDays = 30,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Deny", NetworkBypass = "AzureServices",
            IpRules = ["203.0.113.0/24", "192.0.2.0/24", "198.51.100.0/24"],
            PrivateEndpointNames = ["pe-kv-contoso-shared"],
            EnabledForTemplateDeployment = true,
            AccessPolicies =
            [
                Policy("a1b2c3d4-0001-4000-8000-000000000001", keys: ["all"], secrets: ["all"], certificates: ["all"]),
                Policy("a1b2c3d4-0002-4000-8000-000000000002", secrets: ["get", "list", "set", "delete", "purge"]),
                Policy("a1b2c3d4-0003-4000-8000-000000000003", secrets: ["get", "list"], app: "0f0f0f0f-0000-4000-8000-00000000aaaa"),
                Policy("a1b2c3d4-0004-4000-8000-000000000004", secrets: ["get"]),
                Policy("a1b2c3d4-0005-4000-8000-000000000005", certificates: ["get", "list"]),
                Policy("a1b2c3d4-0006-4000-8000-000000000006", keys: ["get", "wrapKey", "unwrapKey"]),
            ],
            AuditLogsEnabled = true, LogDestinations = ["Storage: stcontosologs"],
            Inventory = Inventory(
                Secret("shared-sftp-password", null),
                Secret("teams-webhook", null),
                Secret("build-agent-pat", null),
                Secret("partner-api-key", now.AddDays(20)),
                Secret("monitoring-token", now.AddDays(100)),
                Cert("shared-contoso-com", now.AddDays(60)))
        });

        // 6. Legacy vault: public, access policies, no purge protection, 7-day retention, expired secrets → E (34)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubShared, "rg-legacy", "kv-contoso-legacy"), Name = "kv-contoso-legacy", ResourceGroup = "rg-legacy",
            SubscriptionId = SubShared, Location = "westeurope", SkuName = "standard", VaultUri = "https://kv-contoso-legacy.vault.azure.net/",
            EnableRbacAuthorization = false, EnableSoftDelete = true, EnablePurgeProtection = false, SoftDeleteRetentionInDays = 7,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Allow", NetworkBypass = "AzureServices",
            EnabledForDeployment = true, EnabledForTemplateDeployment = true, EnabledForDiskEncryption = true,
            AccessPolicies =
            [
                Policy("b1b2c3d4-0001-4000-8000-000000000001", secrets: ["get", "list", "set"]),
                Policy("b1b2c3d4-0002-4000-8000-000000000002", secrets: ["get", "list"], keys: ["get", "list"]),
                Policy("b1b2c3d4-0003-4000-8000-000000000003", certificates: ["get", "list", "import"]),
            ],
            AuditLogsEnabled = true, LogDestinations = ["Storage: stcontosologs"],
            Inventory = Inventory(
                Secret("legacy-db-password", now.AddDays(-120)),
                Secret("ftp-password", now.AddDays(-15)),
                Secret("bootstrap-token", null),
                Secret("license-key", null),
                Secret("backup-encryption-key", now.AddDays(400)),
                Key("legacy-signing-key", null))
        });

        // 7. Dev vault: everything wrong → F (4)
        list.Add(new KeyVaultInfo
        {
            Id = VaultId(SubShared, "rg-dev", "kv-contoso-dev"), Name = "kv-contoso-dev", ResourceGroup = "rg-dev",
            SubscriptionId = SubShared, Location = "northeurope", SkuName = "standard", VaultUri = "https://kv-contoso-dev.vault.azure.net/",
            EnableRbacAuthorization = false, EnableSoftDelete = false, EnablePurgeProtection = false, SoftDeleteRetentionInDays = 7,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Allow", NetworkBypass = "AzureServices",
            EnabledForDeployment = true, EnabledForTemplateDeployment = true,
            AccessPolicies =
            [
                Policy("c1b2c3d4-0001-4000-8000-000000000001", keys: ["all"], secrets: ["all"], certificates: ["all"]),
                Policy("c1b2c3d4-0002-4000-8000-000000000002", keys: ["all"], secrets: ["all"], certificates: ["all"]),
                Policy("c1b2c3d4-0003-4000-8000-000000000003", secrets: ["all"]),
                Policy("c1b2c3d4-0004-4000-8000-000000000004", secrets: ["get", "list", "set", "delete"]),
                Policy("c1b2c3d4-0005-4000-8000-000000000005", secrets: ["get", "list", "set", "delete"]),
                Policy("c1b2c3d4-0006-4000-8000-000000000006", secrets: ["get", "list"]),
                Policy("c1b2c3d4-0007-4000-8000-000000000007", secrets: ["get", "list"]),
                Policy("c1b2c3d4-0008-4000-8000-000000000008", secrets: ["get"]),
            ],
            AuditLogsEnabled = false, LogDestinations = [],
            Inventory = Inventory(
                Secret("dev-sql-password", null),
                Secret("dev-storage-key", null),
                Secret("dev-cosmos-key", null),
                Secret("dev-service-principal", null),
                Secret("dev-api-key", now.AddDays(-200)))
        });

        return list;
    }

    // ── Builders ─────────────────────────────────────────────────────────────

    private static KeyVaultInventory Inventory(params VaultItemInfo[] items) => new() { Items = items.ToList() };

    private static VaultItemInfo Secret(string name, DateTimeOffset? expires, bool enabled = true) => new()
    {
        Kind = VaultItemKind.Secret, Name = name, Id = $"https://demo.vault.azure.net/secrets/{name}", Enabled = enabled,
        Expires = expires, Created = DateTimeOffset.UtcNow.AddDays(-300), Updated = DateTimeOffset.UtcNow.AddDays(-30), ContentType = "text/plain"
    };

    private static VaultItemInfo Key(string name, DateTimeOffset? expires) => new()
    {
        Kind = VaultItemKind.Key, Name = name, Id = $"https://demo.vault.azure.net/keys/{name}", Expires = expires,
        Created = DateTimeOffset.UtcNow.AddDays(-300), Updated = DateTimeOffset.UtcNow.AddDays(-300)
    };

    private static VaultItemInfo Cert(string name, DateTimeOffset expires) => new()
    {
        Kind = VaultItemKind.Certificate, Name = name, Id = $"https://demo.vault.azure.net/certificates/{name}", Expires = expires,
        Created = DateTimeOffset.UtcNow.AddDays(-100), Updated = DateTimeOffset.UtcNow.AddDays(-100)
    };

    /// <summary>The key or secret Azure manages alongside a certificate; listed by the data plane but rated via the certificate only.</summary>
    private static VaultItemInfo Managed(VaultItemKind kind, string name, DateTimeOffset expires) => new()
    {
        Kind = kind, Name = name, Managed = true, Expires = expires,
        Id = $"https://demo.vault.azure.net/{(kind == VaultItemKind.Key ? "keys" : "secrets")}/{name}",
        ContentType = kind == VaultItemKind.Secret ? "application/x-pkcs12" : "",
        Created = DateTimeOffset.UtcNow.AddDays(-100), Updated = DateTimeOffset.UtcNow.AddDays(-100)
    };

    private static AccessPolicyInfo Policy(string objectId, string[]? keys = null, string[]? secrets = null, string[]? certificates = null, string? app = null) => new()
    {
        ObjectId = objectId, TenantId = TenantId, ApplicationId = app ?? "",
        KeyPermissions = (keys ?? []).ToList(), SecretPermissions = (secrets ?? []).ToList(), CertificatePermissions = (certificates ?? []).ToList()
    };
}
