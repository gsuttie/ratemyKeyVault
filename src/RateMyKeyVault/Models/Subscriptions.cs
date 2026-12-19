namespace RateMyKeyVault.Models;

public sealed class SubscriptionInfo
{
    public string SubscriptionId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string State { get; set; } = string.Empty;
    public string TenantId { get; set; } = string.Empty;
}

public sealed class TenantInfo
{
    public string TenantId { get; set; } = string.Empty;
    public string DisplayName { get; set; } = string.Empty;
    public string DefaultDomain { get; set; } = string.Empty;

    public string BestName => string.IsNullOrWhiteSpace(DisplayName) ? TenantId : DisplayName;
}

/// <summary>Number of key vaults in one subscription (from Azure Resource Graph).</summary>
public sealed class KeyVaultSubscriptionSummary
{
    public string SubscriptionId { get; set; } = string.Empty;
    public int VaultCount { get; set; }
    public bool IsRelevant => VaultCount > 0;
}
