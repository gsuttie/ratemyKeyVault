using System.Text.Json;

namespace RateMyKeyVault.Services.Azure;

/// <summary>
/// Thin, read-only access to the Azure data planes the app needs. Everything the app knows about a
/// customer's key vaults comes through here, so tests can substitute canned JSON.
/// </summary>
public interface IAzureApi
{
    /// <summary>Runs an Azure Resource Graph query across the given subscriptions, following $skipToken paging.</summary>
    Task<List<JsonElement>> QueryResourceGraphAsync(string query, IReadOnlyCollection<string> subscriptionIds, string? tenantId, CancellationToken ct = default);

    /// <summary>GETs an ARM collection URL and returns the concatenated "value" items across nextLink pages.</summary>
    Task<List<JsonElement>> GetArmListAsync(string url, string? tenantId, CancellationToken ct = default);

    /// <summary>GETs a Key Vault data-plane collection URL (secrets, keys, certificates) and returns the concatenated "value" items across nextLink pages.</summary>
    Task<List<JsonElement>> GetKeyVaultListAsync(string url, string? tenantId, CancellationToken ct = default);
}

/// <summary>A non-success HTTP response from Azure, keeping the body so callers can explain the cause.</summary>
public sealed class AzureHttpException : InvalidOperationException
{
    public int StatusCode { get; }
    public string Body { get; }

    public AzureHttpException(int statusCode, string body)
        : base($"HTTP {statusCode}: {(body.Length <= 300 ? body : body[..300] + "…")}")
    {
        StatusCode = statusCode;
        Body = body;
    }
}
