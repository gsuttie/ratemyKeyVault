using System.Text.Json;
using RateMyKeyVault.Models;
using RateMyKeyVault.Services;
using RateMyKeyVault.Services.Azure;
using Xunit;

namespace RateMyKeyVault.Tests;

/// <summary>Parsing of the raw Azure Resource Graph / ARM / data-plane JSON shapes into the estate model.</summary>
public class KeyVaultDiscoveryParsingTests
{
    private static JsonElement J(string json) => JsonDocument.Parse(json).RootElement.Clone();

    private const string VaultId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1";

    [Fact]
    public void ParseVault_ReadsEveryControlPlaneProperty()
    {
        var row = J($$"""
        {
          "id": "{{VaultId}}", "name": "kv1", "type": "microsoft.keyvault/vaults", "location": "westeurope",
          "resourceGroup": "rg", "subscriptionId": "s1", "tenantId": "t1",
          "properties": {
            "sku": { "family": "A", "name": "premium" },
            "tenantId": "t1",
            "vaultUri": "https://kv1.vault.azure.net/",
            "enableRbacAuthorization": true,
            "enableSoftDelete": true,
            "enablePurgeProtection": true,
            "softDeleteRetentionInDays": 90,
            "enabledForDeployment": false,
            "enabledForDiskEncryption": true,
            "enabledForTemplateDeployment": false,
            "publicNetworkAccess": "Enabled",
            "networkAcls": {
              "bypass": "AzureServices", "defaultAction": "Deny",
              "ipRules": [ { "value": "203.0.113.0/24" }, { "value": "198.51.100.17/32" } ],
              "virtualNetworkRules": [ { "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/app" } ]
            },
            "privateEndpointConnections": [
              { "id": "{{VaultId}}/privateEndpointConnections/pec1", "properties": { "privateEndpoint": { "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/privateEndpoints/pe-kv1" }, "privateLinkServiceConnectionState": { "status": "Approved" } } },
              { "id": "{{VaultId}}/privateEndpointConnections/pec2", "properties": { "privateEndpoint": { "id": "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/privateEndpoints/pe-rejected" }, "privateLinkServiceConnectionState": { "status": "Rejected" } } }
            ],
            "accessPolicies": [
              { "tenantId": "t1", "objectId": "o1", "applicationId": "app1", "permissions": { "keys": ["get", "list"], "secrets": ["get", "list", "purge"], "certificates": [], "storage": [] } }
            ]
          }
        }
        """);

        var v = KeyVaultDiscoveryService.ParseVault(row);

        Assert.Equal("kv1", v.Name);
        Assert.Equal("premium", v.SkuName);
        Assert.True(v.IsPremium);
        Assert.Equal("https://kv1.vault.azure.net/", v.VaultUri);
        Assert.True(v.EnableRbacAuthorization);
        Assert.True(v.EnableSoftDelete);
        Assert.True(v.EnablePurgeProtection);
        Assert.Equal(90, v.SoftDeleteRetentionInDays);
        Assert.True(v.EnabledForDiskEncryption);
        Assert.Equal(1, v.PlatformFlagCount);
        Assert.Equal("Deny", v.NetworkDefaultAction);
        Assert.True(v.HasFirewallDeny);
        Assert.False(v.IsPublicOpen);
        Assert.Equal(2, v.IpRules.Count);
        Assert.Equal(1, v.VirtualNetworkRuleCount);
        Assert.Equal(["pe-kv1"], v.PrivateEndpointNames);   // the rejected connection is not a usable endpoint
        var policy = Assert.Single(v.AccessPolicies);
        Assert.Equal("o1 (app app1)", policy.Display);
        Assert.True(policy.GrantsPurge);
        Assert.True(policy.IsBroad);
    }

    [Fact]
    public void ParseVault_DefaultsWhenPropertiesAreAbsent()
    {
        var row = J($$"""
        { "id": "{{VaultId}}", "name": "kv1", "resourceGroup": "rg", "subscriptionId": "s1",
          "properties": { "sku": { "name": "standard" }, "vaultUri": "https://kv1.vault.azure.net/", "accessPolicies": [] } }
        """);

        var v = KeyVaultDiscoveryService.ParseVault(row);

        Assert.False(v.EnableRbacAuthorization);
        Assert.Null(v.EnableSoftDelete);           // not reported
        Assert.False(v.EnablePurgeProtection);     // absent = off
        Assert.Null(v.SoftDeleteRetentionInDays);
        Assert.True(v.IsPublicOpen);               // no networkAcls, no publicNetworkAccess = open
        Assert.False(v.HasPrivateEndpoint);
        Assert.Equal("Public", v.NetworkLabel);
        Assert.Equal("Access policies", v.AccessModelLabel);
    }

    [Fact]
    public void ParseVault_PublicNetworkAccessDisabled_WinsOverFirewallAllow()
    {
        var row = J($$"""
        { "id": "{{VaultId}}", "name": "kv1", "properties": { "publicNetworkAccess": "Disabled", "networkAcls": { "defaultAction": "Allow" } } }
        """);
        var v = KeyVaultDiscoveryService.ParseVault(row);
        Assert.True(v.IsPublicAccessDisabled);
        Assert.False(v.IsPublicOpen);
        Assert.Equal("Public access disabled", v.NetworkLabel);
    }

    [Fact]
    public void ParseItems_ReadsSecretsKeysAndCertificates_WithEpochTimestamps()
    {
        var secrets = J("""
        [
          { "id": "https://kv1.vault.azure.net/secrets/db-password", "attributes": { "enabled": true, "exp": 1800000000, "nbf": 1700000000, "created": 1690000000, "updated": 1690000000 }, "contentType": "text/plain" },
          { "id": "https://kv1.vault.azure.net/secrets/tls", "attributes": { "enabled": true }, "managed": true, "contentType": "application/x-pkcs12" },
          { "id": "https://kv1.vault.azure.net/secrets/old", "attributes": { "enabled": false, "exp": 1600000000 } }
        ]
        """).EnumerateArray().ToList();
        var keys = J("""
        [ { "kid": "https://kv1.vault.azure.net/keys/cmk", "attributes": { "enabled": true, "exp": 1900000000 } } ]
        """).EnumerateArray().ToList();
        var certs = J("""
        [ { "id": "https://kv1.vault.azure.net/certificates/tls", "x5t": "abc", "attributes": { "enabled": true, "exp": 1800000000 } } ]
        """).EnumerateArray().ToList();

        var items = KeyVaultDiscoveryService.ParseItems(secrets, VaultItemKind.Secret)
            .Concat(KeyVaultDiscoveryService.ParseItems(keys, VaultItemKind.Key))
            .Concat(KeyVaultDiscoveryService.ParseItems(certs, VaultItemKind.Certificate)).ToList();

        Assert.Equal(5, items.Count);
        var db = items.Single(i => i.Name == "db-password");
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1800000000), db.Expires);
        Assert.Equal("text/plain", db.ContentType);
        Assert.True(items.Single(i => i.Kind == VaultItemKind.Secret && i.Name == "tls").Managed);
        Assert.Null(items.Single(i => i.Kind == VaultItemKind.Secret && i.Name == "tls").Expires);
        Assert.False(items.Single(i => i.Name == "old").Enabled);
        Assert.Equal("cmk", items.Single(i => i.Kind == VaultItemKind.Key).Name);
        Assert.Equal("tls", items.Single(i => i.Kind == VaultItemKind.Certificate).Name);

        var inventory = new KeyVaultInventory { Items = items };
        Assert.Equal(2, inventory.Secrets.Count());        // managed secret excluded
        Assert.Equal(3, inventory.Rated.Count);            // db-password, cmk, tls certificate (old is disabled, managed excluded)
        Assert.Equal(1, inventory.DisabledCount);
    }

    [Theory]
    [InlineData("https://kv1.vault.azure.net/secrets/name/0123abcd", "name")]
    [InlineData("https://kv1.vault.azure.net/keys/cmk", "cmk")]
    [InlineData("https://kv1.vault.azure.net/certificates/www-contoso-com", "www-contoso-com")]
    [InlineData("weird", "weird")]
    public void NameFromId_TakesTheSegmentAfterTheCollection(string id, string expected) =>
        Assert.Equal(expected, KeyVaultDiscoveryService.NameFromId(id));

    [Fact]
    public void ParseDiagnosticSettings_RecognisesAuditEventCategoryAndGroups()
    {
        var settings = J("""
        [
          { "name": "to-storage", "properties": { "storageAccountId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stlogs",
              "logs": [ { "category": "AzurePolicyEvaluationDetails", "enabled": true } ] } },
          { "name": "to-law", "properties": { "workspaceId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/law",
              "logs": [ { "categoryGroup": "audit", "enabled": true } ] } },
          { "name": "to-hub", "properties": { "eventHubAuthorizationRuleId": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns/authorizationrules/RootManageSharedAccessKey", "eventHubName": "kv-logs",
              "logs": [ { "category": "AuditEvent", "enabled": false } ] } }
        ]
        """).EnumerateArray().ToList();

        var d = KeyVaultDiscoveryService.ParseDiagnosticSettings(settings);

        Assert.True(d.Enabled);
        Assert.Equal(["Log Analytics: law"], d.Destinations);   // storage setting has no audit log; event hub setting has it disabled
        Assert.Single(d.WorkspaceIds);
    }

    [Fact]
    public void ParseDiagnosticSettings_NoSettings_MeansDisabled()
    {
        var d = KeyVaultDiscoveryService.ParseDiagnosticSettings([]);
        Assert.False(d.Enabled);
        Assert.Empty(d.Destinations);
    }

    [Fact]
    public void DescribeDataPlaneError_ExplainsFirewallRbacAndDns()
    {
        var firewall = new AzureHttpException(403, """{"error":{"code":"Forbidden","message":"Client address is not authorized and caller is not a trusted service.","innererror":{"code":"ForbiddenByFirewall"}}}""");
        var rbac = new AzureHttpException(403, """{"error":{"code":"Forbidden","message":"Caller is not authorized to perform action on resource.","innererror":{"code":"ForbiddenByRbac"}}}""");
        var policy = new AzureHttpException(403, """{"error":{"code":"Forbidden","message":"The user, group or application does not have secrets list permission on key vault","innererror":{"code":"AccessDenied"}}}""");
        var dns = new HttpRequestException("No such host is known. (kv-private.vault.azure.net:443)");
        var unauthorized = new AzureHttpException(401, """{"error":{"code":"Unauthorized","message":"AKV10022: Invalid audience."}}""");

        Assert.Contains("firewall", KeyVaultDiscoveryService.DescribeDataPlaneError(firewall));
        Assert.Contains("Key Vault Reader", KeyVaultDiscoveryService.DescribeDataPlaneError(rbac));
        Assert.Contains("Key Vault Reader", KeyVaultDiscoveryService.DescribeDataPlaneError(policy));
        Assert.Contains("DNS", KeyVaultDiscoveryService.DescribeDataPlaneError(dns));
        Assert.Contains("tenant", KeyVaultDiscoveryService.DescribeDataPlaneError(unauthorized));
        Assert.Equal("boom", KeyVaultDiscoveryService.DescribeDataPlaneError(new InvalidOperationException("boom")));

        Assert.Equal(InventoryErrorKind.Firewall, KeyVaultDiscoveryService.ClassifyDataPlaneError(firewall).Kind);
        Assert.Equal(InventoryErrorKind.Permission, KeyVaultDiscoveryService.ClassifyDataPlaneError(rbac).Kind);
        Assert.Equal(InventoryErrorKind.Permission, KeyVaultDiscoveryService.ClassifyDataPlaneError(policy).Kind);
        Assert.Equal(InventoryErrorKind.Dns, KeyVaultDiscoveryService.ClassifyDataPlaneError(dns).Kind);
        Assert.Equal(InventoryErrorKind.Auth, KeyVaultDiscoveryService.ClassifyDataPlaneError(unauthorized).Kind);
        Assert.Equal(InventoryErrorKind.Other, KeyVaultDiscoveryService.ClassifyDataPlaneError(new InvalidOperationException("boom")).Kind);
    }

    [Fact]
    public void FirewallError_FromARealVault_NamesTheBlockedClientAddress()
    {
        // The exact shape Key Vault returns when the caller's IP is not in the firewall rules.
        var ex = new AzureHttpException(403,
            "{\"error\":{\"code\":\"Forbidden\",\"message\":\"Client address is not authorized and caller is not a trusted service.\\r\\nClient address: 90.193.216.203\\r\\nCaller: appid=04b07795-8ddb-461a-bbee-02f9e1bf7b46;oid=8bb78caa-1f03-4075-bf44-2dad3db949d2;iss=https://sts.windows.net/96f7eb4e/\\r\\nVault: kv-beta-tma-weu;location=westeurope\",\"innererror\":{\"code\":\"ForbiddenByFirewall\"}}}");

        var (kind, reason) = KeyVaultDiscoveryService.ClassifyDataPlaneError(ex);

        Assert.Equal(InventoryErrorKind.Firewall, kind);
        Assert.Equal("the vault firewall blocks this machine's address (90.193.216.203)", reason);
        Assert.Contains("add your client IP", InventoryErrorHelp.HowToFix(kind));
        Assert.Contains("partial credit", InventoryErrorHelp.WhatItMeans(kind));
    }

    [Fact]
    public void EveryErrorKind_HasHelpText()
    {
        foreach (var kind in Enum.GetValues<InventoryErrorKind>())
        {
            Assert.False(string.IsNullOrWhiteSpace(InventoryErrorHelp.Title(kind)));
            Assert.False(string.IsNullOrWhiteSpace(InventoryErrorHelp.WhatItMeans(kind)));
            Assert.Contains("re-rate", InventoryErrorHelp.HowToFix(kind));
        }
    }

    [Fact]
    public async Task ScanAsync_ReadsDiagnosticsAndInventory_AndRecordsUnreachableVaults()
    {
        var api = new FakeAzureApi();
        api.ArmLists[$"{AzureApi.ArmBase}{VaultId}/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview"] =
            """[ { "properties": { "workspaceId": "/w/law", "logs": [ { "category": "AuditEvent", "enabled": true } ] } } ]""";
        api.VaultLists["https://kv1.vault.azure.net/secrets?api-version=7.4"] = """[ { "id": "https://kv1.vault.azure.net/secrets/s1", "attributes": { "enabled": true, "exp": 1800000000 } } ]""";
        api.VaultLists["https://kv1.vault.azure.net/keys?api-version=7.4"] = "[]";
        api.VaultLists["https://kv1.vault.azure.net/certificates?api-version=7.4"] = "[]";

        var reachable = new KeyVaultInfo { Id = VaultId, Name = "kv1", SubscriptionId = "s1", VaultUri = "https://kv1.vault.azure.net/", EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true, PublicNetworkAccess = "Disabled" };
        var locked = new KeyVaultInfo { Id = VaultId + "-locked", Name = "kv-locked", SubscriptionId = "s1", VaultUri = "https://kv-locked.vault.azure.net/" };
        var service = new KeyVaultDiscoveryService(api, Microsoft.Extensions.Logging.Abstractions.NullLogger<KeyVaultDiscoveryService>.Instance);

        var result = await service.ScanAsync([reachable, locked], "t1");

        Assert.True(reachable.AuditLogsEnabled);
        Assert.Equal(["Log Analytics: law"], reachable.LogDestinations);
        Assert.NotNull(reachable.Inventory);
        Assert.Single(reachable.Inventory!.Items);

        Assert.Null(locked.AuditLogsEnabled);          // diagnostics URL not faked → unknown
        Assert.Null(locked.Inventory);
        Assert.Contains("firewall", locked.InventoryError);
        Assert.Equal(InventoryErrorKind.Firewall, locked.InventoryErrorKind);
        Assert.Equal(InventoryErrorKind.None, reachable.InventoryErrorKind);
        Assert.Equal(2, result.Ratings.Count);
        Assert.Contains(result.Warnings, w => w.Contains("Diagnostic settings could not be read for 1"));
        // The warning names the vault and the reason, so the user sees the error without opening anything.
        Assert.Contains(result.Warnings, w => w.Contains("could not be listed for 1 vault (kv-locked: the vault firewall blocks"));
        Assert.Contains(result.Findings, f => f.Category == "Inventory not readable");
    }

    [Fact]
    public async Task DiscoverAndSummaries_UseResourceGraph()
    {
        var api = new FakeAzureApi();
        api.GraphRows["summarize"] = $$"""[ { "subscriptionId": "s1", "cnt": 3 } ]""";
        api.GraphRows["project"] = $$"""[ { "id": "{{VaultId}}", "name": "kv1", "subscriptionId": "s1", "properties": { "vaultUri": "https://kv1.vault.azure.net/" } } ]""";
        var service = new KeyVaultDiscoveryService(api, Microsoft.Extensions.Logging.Abstractions.NullLogger<KeyVaultDiscoveryService>.Instance);

        var summaries = await service.GetSummariesAsync(["s1", "s2"], "t1");
        Assert.Equal(3, summaries["s1"].VaultCount);
        Assert.Equal(0, summaries["s2"].VaultCount);
        Assert.True(summaries["s1"].IsRelevant);

        var vaults = await service.DiscoverAsync(["s1"], "t1");
        Assert.Single(vaults);
        Assert.Equal("kv1", vaults[0].Name);
    }

    /// <summary>Canned-JSON IAzureApi: unknown ARM URLs throw, unknown vault URLs look like a firewall block.</summary>
    private sealed class FakeAzureApi : IAzureApi
    {
        public Dictionary<string, string> GraphRows { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> ArmLists { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> VaultLists { get; } = new(StringComparer.OrdinalIgnoreCase);

        public Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default)
        {
            var key = GraphRows.Keys.FirstOrDefault(k => query.Contains(k, StringComparison.OrdinalIgnoreCase));
            return Task.FromResult(key is null ? [] : J(GraphRows[key]).EnumerateArray().Select(e => e.Clone()).ToList());
        }

        public Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default) =>
            ArmLists.TryGetValue(url, out var json)
                ? Task.FromResult(J(json).EnumerateArray().Select(e => e.Clone()).ToList())
                : throw new AzureHttpException(404, "not found");

        public Task<List<JsonElement>> GetKeyVaultListAsync(string url, string? tenantId, CancellationToken ct = default) =>
            VaultLists.TryGetValue(url, out var json)
                ? Task.FromResult(J(json).EnumerateArray().Select(e => e.Clone()).ToList())
                : throw new AzureHttpException(403, """{"error":{"code":"Forbidden","innererror":{"code":"ForbiddenByFirewall"}}}""");
    }
}
