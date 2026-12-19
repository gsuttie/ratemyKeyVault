using RateMyKeyVault.Models;
using RateMyKeyVault.Services;
using Xunit;

namespace RateMyKeyVault.Tests;

public class KeyVaultFindingsBuilderTests
{
    private static KeyVaultScanResult Estate() => new() { Vaults = DemoDataService.Vaults() };

    [Fact]
    public void EveryFindingHasAFix_AndIsOrderedBySeverity()
    {
        var findings = KeyVaultFindingsBuilder.Build(Estate());

        Assert.NotEmpty(findings);
        Assert.All(findings, f => Assert.False(string.IsNullOrWhiteSpace(f.Fix)));
        Assert.All(findings, f => Assert.NotEqual(KeyVaultFindingsBuilder.FixFor("nonexistent"), f.Fix));

        var order = findings.Select(f => KeyVaultFindingsBuilder.SeverityOrder(f.Severity)).ToList();
        Assert.Equal(order.OrderBy(o => o), order);
    }

    [Fact]
    public void SampleEstate_ProducesEveryCategory()
    {
        var categories = KeyVaultFindingsBuilder.Build(Estate()).Select(f => f.Category).ToHashSet();

        foreach (var expected in KeyVaultFindingsBuilder.FixByCategory.Keys)
            Assert.Contains(expected, categories);
    }

    [Fact]
    public void Severities_MatchTheRisk()
    {
        var findings = KeyVaultFindingsBuilder.Build(Estate());

        Assert.All(findings.Where(f => f.Category is "Public network access" or "Soft delete disabled" or "Over-permissive access policy" or "Expired items"), f => Assert.Equal("High", f.Severity));
        Assert.All(findings.Where(f => f.Category is "Purge protection disabled" or "Legacy access policies" or "Audit logging disabled" or "Expiring soon" or "No expiry date"), f => Assert.Equal("Medium", f.Severity));
        Assert.All(findings.Where(f => f.Category is "No private endpoint" or "Logs not in Log Analytics" or "Inventory not readable" or "Short retention" or "Platform access flags"), f => Assert.Equal("Info", f.Severity));
    }

    [Fact]
    public void ExpiredItems_NamesTheItems()
    {
        var f = KeyVaultFindingsBuilder.Build(Estate()).Single(f => f.Category == "Expired items" && f.ResourceName == "kv-contoso-legacy");
        Assert.Contains("secret 'legacy-db-password'", f.Message);
        Assert.Contains("secret 'ftp-password'", f.Message);
    }

    [Fact]
    public void ShortRetention_IsNotReportedWhenSoftDeleteIsOff()
    {
        var findings = KeyVaultFindingsBuilder.Build(Estate());
        Assert.DoesNotContain(findings, f => f.Category == "Short retention" && f.ResourceName == "kv-contoso-dev");
        Assert.Contains(findings, f => f.Category == "Short retention" && f.ResourceName == "kv-contoso-legacy");
    }

    [Fact]
    public void CleanVault_HasNoFindings()
    {
        var result = new KeyVaultScanResult
        {
            Vaults =
            [
                new KeyVaultInfo
                {
                    Id = "/kv", Name = "kv", EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true,
                    SoftDeleteRetentionInDays = 90, PublicNetworkAccess = "Disabled", PrivateEndpointNames = ["pe"],
                    AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law"],
                    Inventory = new KeyVaultInventory { Items = [new VaultItemInfo { Kind = VaultItemKind.Secret, Name = "s", Expires = DateTimeOffset.UtcNow.AddDays(100) }] }
                }
            ]
        };
        Assert.Empty(KeyVaultFindingsBuilder.Build(result));
    }
}
