namespace RateMyKeyVault.Models;

/// <summary>One Azure Key Vault as discovered through Resource Graph, plus diagnostics and item metadata read during the scan.</summary>
public sealed class KeyVaultInfo
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string ResourceGroup { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;

    /// <summary>"standard" or "premium".</summary>
    public string SkuName { get; set; } = string.Empty;
    public string VaultUri { get; set; } = string.Empty;

    public bool EnableRbacAuthorization { get; set; }

    /// <summary>True/false when reported; null when the property is absent from the resource.</summary>
    public bool? EnableSoftDelete { get; set; }

    /// <summary>Azure omits the property when purge protection is off, so absent means false.</summary>
    public bool EnablePurgeProtection { get; set; }
    public int? SoftDeleteRetentionInDays { get; set; }

    public bool EnabledForDeployment { get; set; }
    public bool EnabledForDiskEncryption { get; set; }
    public bool EnabledForTemplateDeployment { get; set; }

    /// <summary>"Enabled", "Disabled" or "" (absent = Enabled).</summary>
    public string PublicNetworkAccess { get; set; } = string.Empty;

    /// <summary>Firewall default action: "Allow", "Deny" or "" (absent = Allow).</summary>
    public string NetworkDefaultAction { get; set; } = string.Empty;
    public string NetworkBypass { get; set; } = string.Empty;
    public List<string> IpRules { get; set; } = new();
    public int VirtualNetworkRuleCount { get; set; }
    public List<string> PrivateEndpointNames { get; set; } = new();

    public List<AccessPolicyInfo> AccessPolicies { get; set; } = new();

    public bool? AuditLogsEnabled { get; set; }
    public List<string> LogDestinations { get; set; } = new();
    public List<string> LogWorkspaceIds { get; set; } = new();

    /// <summary>Secrets, keys and certificates (metadata only); null when the data plane could not be read.</summary>
    public KeyVaultInventory? Inventory { get; set; }
    public string? InventoryError { get; set; }
    public InventoryErrorKind InventoryErrorKind { get; set; }

    public bool IsPublicAccessDisabled => PublicNetworkAccess.Equals("Disabled", StringComparison.OrdinalIgnoreCase);
    public bool HasFirewallDeny => NetworkDefaultAction.Equals("Deny", StringComparison.OrdinalIgnoreCase);
    public bool IsPublicOpen => !IsPublicAccessDisabled && !HasFirewallDeny;
    public bool HasPrivateEndpoint => PrivateEndpointNames.Count > 0;
    public bool IsPremium => SkuName.Contains("premium", StringComparison.OrdinalIgnoreCase);

    public int PlatformFlagCount => (EnabledForDeployment ? 1 : 0) + (EnabledForDiskEncryption ? 1 : 0) + (EnabledForTemplateDeployment ? 1 : 0);

    public IEnumerable<string> PlatformFlagNames
    {
        get
        {
            if (EnabledForDeployment) yield return "VM deployment";
            if (EnabledForTemplateDeployment) yield return "ARM template deployment";
            if (EnabledForDiskEncryption) yield return "disk encryption";
        }
    }

    public string SkuLabel => string.IsNullOrEmpty(SkuName) ? "Standard" : char.ToUpperInvariant(SkuName[0]) + SkuName[1..].ToLowerInvariant();
    public string AccessModelLabel => EnableRbacAuthorization ? "Azure RBAC" : "Access policies";
    public string NetworkLabel => IsPublicAccessDisabled ? "Public access disabled" : HasFirewallDeny ? "Firewall (deny by default)" : "Public";
}

/// <summary>Why the secrets, keys and certificates of a vault could not be listed.</summary>
public enum InventoryErrorKind { None, Firewall, Permission, Dns, Auth, Other }

/// <summary>Plain-language explanation of an inventory error, shown wherever the gap is reported.</summary>
public static class InventoryErrorHelp
{
    public static string Title(InventoryErrorKind kind) => kind switch
    {
        InventoryErrorKind.Firewall => "Blocked by the vault firewall",
        InventoryErrorKind.Permission => "Missing permission",
        InventoryErrorKind.Dns => "Private endpoint only",
        InventoryErrorKind.Auth => "Token rejected",
        _ => "Contents could not be listed"
    };

    public static string WhatItMeans(InventoryErrorKind kind) => kind switch
    {
        InventoryErrorKind.Firewall => "The vault's network rules reject requests from the address this app is running on. Only the vault's configuration was rated; the expiry state of its secrets, keys and certificates is unknown and the hygiene category received partial credit.",
        InventoryErrorKind.Permission => "The signed-in identity can see the vault but is not allowed to list what it holds. Only the configuration was rated; the hygiene category received partial credit.",
        InventoryErrorKind.Dns => "The vault's public DNS name does not resolve from this machine, which means public access is off and the vault is reachable only through its private endpoint. Only the configuration was rated.",
        InventoryErrorKind.Auth => "The vault rejected the access token, usually because the vault belongs to a different Entra tenant than the one you signed in to. Only the configuration was rated.",
        _ => "The data-plane request failed for a reason the app does not recognise. Only the configuration was rated; the hygiene category received partial credit."
    };

    public static string HowToFix(InventoryErrorKind kind) => kind switch
    {
        InventoryErrorKind.Firewall => "Add this machine's public address to the vault firewall (Networking → Firewalls and virtual networks → Firewall → add your client IP), or run RateMyKeyVault from a network the vault allows (a virtual network with a service endpoint or private endpoint). Then re-rate.",
        InventoryErrorKind.Permission => "Assign the Key Vault Reader role to the signed-in identity at the vault scope (it reads metadata only and cannot see secret values). For a vault still on access policies, grant list on secrets, keys and certificates. Then re-rate.",
        InventoryErrorKind.Dns => "Run RateMyKeyVault from a machine inside the virtual network (or connected to it) that resolves the vault's privatelink DNS zone, with Key Vault Reader on the vault. Then re-rate.",
        InventoryErrorKind.Auth => "Sign in to the vault's tenant (az login --tenant <tenant-id>), press Reload on the Scope step and re-rate.",
        _ => "Check the message, confirm the vault is reachable from this machine and that the identity has Key Vault Reader, then re-rate."
    };
}

public sealed class AccessPolicyInfo
{
    public string ObjectId { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
    public string ApplicationId { get; set; } = string.Empty;
    public List<string> KeyPermissions { get; set; } = new();
    public List<string> SecretPermissions { get; set; } = new();
    public List<string> CertificatePermissions { get; set; } = new();
    public List<string> StoragePermissions { get; set; } = new();

    public int PermissionCount => KeyPermissions.Count + SecretPermissions.Count + CertificatePermissions.Count + StoragePermissions.Count;

    private IEnumerable<string> All => KeyPermissions.Concat(SecretPermissions).Concat(CertificatePermissions).Concat(StoragePermissions);

    public bool GrantsPurge => All.Any(p => p.Equals("purge", StringComparison.OrdinalIgnoreCase));
    public bool GrantsAll => All.Any(p => p.Equals("all", StringComparison.OrdinalIgnoreCase));

    /// <summary>A policy that can purge soft-deleted items or uses the legacy wildcard is over-permissive.</summary>
    public bool IsBroad => GrantsPurge || GrantsAll;

    public string Display => string.IsNullOrEmpty(ApplicationId) ? ObjectId : $"{ObjectId} (app {ApplicationId})";
}

public enum VaultItemKind { Secret, Key, Certificate }

/// <summary>Metadata of one secret, key or certificate. Values and key material are never read.</summary>
public sealed class VaultItemInfo
{
    public VaultItemKind Kind { get; set; }
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public DateTimeOffset? Expires { get; set; }
    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? Created { get; set; }
    public DateTimeOffset? Updated { get; set; }
    public string ContentType { get; set; } = string.Empty;

    /// <summary>True for the key and secret Azure manages on behalf of a certificate.</summary>
    public bool Managed { get; set; }

    public string KindLabel => Kind switch { VaultItemKind.Secret => "Secret", VaultItemKind.Key => "Key", _ => "Certificate" };

    public bool IsExpired(DateTimeOffset now) => Expires is { } e && e <= now;
    public bool ExpiresWithin(DateTimeOffset now, TimeSpan window) => Expires is { } e && e > now && e <= now + window;
}

public sealed class KeyVaultInventory
{
    public List<VaultItemInfo> Items { get; set; } = new();
    public DateTimeOffset ReadAt { get; set; } = DateTimeOffset.UtcNow;

    public IEnumerable<VaultItemInfo> Secrets => Items.Where(i => i.Kind == VaultItemKind.Secret && !i.Managed);
    public IEnumerable<VaultItemInfo> Keys => Items.Where(i => i.Kind == VaultItemKind.Key && !i.Managed);
    public IEnumerable<VaultItemInfo> Certificates => Items.Where(i => i.Kind == VaultItemKind.Certificate);

    /// <summary>Items that count for hygiene: enabled, and not the key/secret pair Azure manages for a certificate (rated once, via the certificate).</summary>
    public List<VaultItemInfo> Rated => Items.Where(i => !i.Managed && i.Enabled).ToList();
    public int DisabledCount => Items.Count(i => !i.Managed && !i.Enabled);
    public int Total => Items.Count(i => !i.Managed);
}

public sealed class KeyVaultFinding
{
    /// <summary>"High", "Medium" or "Info".</summary>
    public string Severity { get; set; } = "Info";
    public string Category { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public string ResourceName { get; set; } = string.Empty;
    public string ResourceId { get; set; } = string.Empty;
    public string SubscriptionId { get; set; } = string.Empty;

    /// <summary>Concrete guidance on how to fix the finding.</summary>
    public string Fix { get; set; } = string.Empty;
}

/// <summary>Complete result of rating a set of key vaults across one or more subscriptions.</summary>
public sealed class KeyVaultScanResult
{
    public List<KeyVaultInfo> Vaults { get; set; } = new();
    public List<KeyVaultFinding> Findings { get; set; } = new();
    public List<KeyVaultRating> Ratings { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public List<string> SubscriptionIds { get; set; } = new();
    public DateTime CompletedAt { get; set; } = DateTime.Now;

    public void Merge(KeyVaultScanResult other)
    {
        Vaults.AddRange(other.Vaults);
        Findings.AddRange(other.Findings);
        Ratings.AddRange(other.Ratings);
        Warnings.AddRange(other.Warnings);
        foreach (var id in other.SubscriptionIds)
            if (!SubscriptionIds.Contains(id, StringComparer.OrdinalIgnoreCase)) SubscriptionIds.Add(id);
    }
}
