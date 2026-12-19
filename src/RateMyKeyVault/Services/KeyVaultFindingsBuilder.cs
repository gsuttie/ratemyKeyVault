using RateMyKeyVault.Models;

namespace RateMyKeyVault.Services;

/// <summary>Report-only findings for a scan result, each with concrete remediation guidance attached.</summary>
public static class KeyVaultFindingsBuilder
{
    public static readonly IReadOnlyDictionary<string, string> FixByCategory = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["Public network access"] = "Restrict the vault firewall (Networking → Firewalls and virtual networks → Allow public access from specific virtual networks and IP addresses, default action Deny) and add a private endpoint; once every client uses the private endpoint, disable public network access entirely.",
        ["No private endpoint"] = "Create a private endpoint for the vault (Networking → Private endpoint connections → Create) so applications reach it over the virtual network instead of the public endpoint.",
        ["Soft delete disabled"] = "Enable soft delete (Properties → Soft-delete → Enable). It is irreversible and gives a 7–90 day window to recover deleted secrets, keys, certificates and the vault itself.",
        ["Purge protection disabled"] = "Enable purge protection (Properties → Purge protection → Enable). It is irreversible and stops anyone, including administrators, from permanently deleting soft-deleted items before the retention period ends.",
        ["Legacy access policies"] = "Migrate the vault to the Azure RBAC permission model (Access configuration → Azure role-based access control) and replace each access policy with a built-in role assignment such as Key Vault Secrets User, scoped as narrowly as possible.",
        ["Over-permissive access policy"] = "Remove the 'purge' and legacy 'all' permissions from the access policy, and grant only the operations the principal needs (for example get and list on secrets). Better still, move the vault to Azure RBAC.",
        ["Audit logging disabled"] = "Add a diagnostic setting (Diagnostic settings → Add diagnostic setting → category AuditEvent, or the 'audit' category group) that sends the audit log to a Log Analytics workspace, so every read and change of a secret is recorded.",
        ["Logs not in Log Analytics"] = "Add a Log Analytics workspace as a destination of the AuditEvent diagnostic setting so access can be queried with KQL and alerted on.",
        ["Expired items"] = "Rotate the expired secrets, keys and certificates (create a new version with a fresh expiry) and disable the old versions. Applications still using an expired item should be updated before it is disabled.",
        ["Expiring soon"] = "Renew or rotate the items before they expire and update the consuming applications. Consider Event Grid 'SecretNearExpiry' / 'CertificateNearExpiry' notifications or certificate auto-renewal to catch these earlier.",
        ["No expiry date"] = "Set an expiration date on every secret and key (Update-AzKeyVaultSecret -Expires / az keyvault secret set-attributes --expires) so forgotten credentials stop working on a known date and show up in expiry reports.",
        ["Inventory not readable"] = "Grant the scanning identity the Key Vault Reader role (metadata only, it cannot read secret values) and allow its address through the vault firewall, or run the scan from inside the network, so secret, key and certificate hygiene can be assessed.",
        ["Short retention"] = "Raise the soft-delete retention period to 90 days (Properties → Days to retain deleted vaults) to maximise the recovery window; the value can only be increased.",
        ["Platform access flags"] = "Turn off 'Enable access to Azure Virtual Machines for deployment', 'Azure Resource Manager for template deployment' and 'Azure Disk Encryption for volume encryption' (Access configuration → Resource access) unless that integration is actively used.",
    };

    public static string FixFor(string category) =>
        FixByCategory.TryGetValue(category, out var fix)
            ? fix
            : "Review this finding in the Azure Portal and adjust the key vault configuration accordingly.";

    public static List<KeyVaultFinding> Build(KeyVaultScanResult result, DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var findings = new List<KeyVaultFinding>();

        void Add(string severity, string category, string message, KeyVaultInfo v) =>
            findings.Add(new KeyVaultFinding
            {
                Severity = severity, Category = category, Message = message,
                ResourceName = v.Name, ResourceId = v.Id, SubscriptionId = v.SubscriptionId, Fix = FixFor(category)
            });

        foreach (var v in result.Vaults)
        {
            var label = $"Key vault '{v.Name}'";

            if (v.IsPublicOpen)
                Add("High", "Public network access",
                    $"{label} accepts requests from any network — public access is enabled and the firewall default action is Allow.", v);
            if (!v.HasPrivateEndpoint)
                Add("Info", "No private endpoint",
                    $"{label} has no private endpoint; clients use the public endpoint{(v.IsPublicAccessDisabled ? " (which is disabled, so only trusted services can reach it)" : "")}.", v);

            if (v.EnableSoftDelete == false)
                Add("High", "Soft delete disabled",
                    $"{label} has soft delete turned off — deleted items and the vault itself cannot be recovered.", v);
            if (!v.EnablePurgeProtection)
                Add("Medium", "Purge protection disabled",
                    $"{label} has no purge protection — soft-deleted items can be purged immediately.", v);

            if (!v.EnableRbacAuthorization)
            {
                Add("Medium", "Legacy access policies",
                    $"{label} uses the legacy access-policy permission model ({v.AccessPolicies.Count} polic{(v.AccessPolicies.Count == 1 ? "y" : "ies")}) instead of Azure RBAC.", v);
                var broad = v.AccessPolicies.Where(p => p.IsBroad).ToList();
                if (broad.Count > 0)
                    Add("High", "Over-permissive access policy",
                        $"{label} has {broad.Count} access polic{(broad.Count == 1 ? "y" : "ies")} granting purge or wildcard permissions: {string.Join(", ", broad.Take(3).Select(p => p.Display))}{(broad.Count > 3 ? $" (+{broad.Count - 3} more)" : "")}.", v);
            }

            if (v.AuditLogsEnabled == false)
                Add("Medium", "Audit logging disabled",
                    $"{label} has no diagnostic setting sending its AuditEvent log anywhere.", v);
            else if (v.AuditLogsEnabled == true && !v.LogDestinations.Any(d => d.StartsWith("Log Analytics", StringComparison.OrdinalIgnoreCase)))
                Add("Info", "Logs not in Log Analytics",
                    $"{label} sends its audit log to {string.Join(", ", v.LogDestinations)} but not to a Log Analytics workspace.", v);

            if (v.Inventory is null)
            {
                Add("Info", "Inventory not readable",
                    $"{label}: secrets, keys and certificates could not be listed ({v.InventoryError ?? "unknown reason"}), so expiry hygiene was not assessed.", v);
            }
            else
            {
                var items = v.Inventory.Rated;
                var expired = items.Where(i => i.IsExpired(now)).ToList();
                var soon = items.Where(i => i.ExpiresWithin(now, KeyVaultRatingService.ExpiryWarningWindow)).ToList();
                var noExpiry = items.Where(i => !i.Expires.HasValue).ToList();

                if (expired.Count > 0)
                    Add("High", "Expired items",
                        $"{label} has {expired.Count} enabled item(s) past their expiry date: {KeyVaultRatingService.Sample(expired)}.", v);
                if (soon.Count > 0)
                    Add("Medium", "Expiring soon",
                        $"{label} has {soon.Count} item(s) expiring within {KeyVaultRatingService.ExpiryWarningWindow.Days} days: {KeyVaultRatingService.Sample(soon)}.", v);
                if (noExpiry.Count > 0)
                    Add("Medium", "No expiry date",
                        $"{label} has {noExpiry.Count} of {items.Count} enabled item(s) without an expiry date: {KeyVaultRatingService.Sample(noExpiry)}.", v);
            }

            if (v.EnableSoftDelete != false && (v.SoftDeleteRetentionInDays ?? 90) < 90)
                Add("Info", "Short retention",
                    $"{label} keeps deleted items for only {v.SoftDeleteRetentionInDays} days.", v);

            if (v.PlatformFlagCount > 0)
                Add("Info", "Platform access flags",
                    $"{label} is enabled for {string.Join(", ", v.PlatformFlagNames)}.", v);
        }

        return findings
            .OrderBy(f => SeverityOrder(f.Severity))
            .ThenBy(f => f.ResourceName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static int SeverityOrder(string severity) => severity switch { "High" => 0, "Medium" => 1, _ => 2 };
}
