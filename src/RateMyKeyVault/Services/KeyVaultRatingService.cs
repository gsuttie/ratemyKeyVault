using RateMyKeyVault.Models;

namespace RateMyKeyVault.Services;

/// <summary>
/// Pure, deterministic A-F rating calculator for one Key Vault. The weights follow Microsoft's Key Vault
/// best practices, most important first: who can get in (access model), from where (network), whether
/// data can be lost (soft delete / purge protection), visibility (audit logs), the state of what is
/// stored (expiry hygiene) and hardening extras.
///
/// 100 points across six categories, mapped to grades
/// (A >= 90, B >= 75, C >= 60, D >= 45, E >= 30, F below), with hard caps:
/// public network open = max C; soft delete off = max C; purge protection off = max B;
/// audit logging off = max B; expired items still enabled = max B.
/// </summary>
public static class KeyVaultRatingService
{
    // Category weights (sum = 100).
    public const int AccessPts  = 25; // RBAC 15 + least privilege 10
    public const int NetworkPts = 20; // restricted 12 + fully disabled 3 + private endpoint 5
    public const int DataPts    = 20; // soft delete 8 + purge protection 12
    public const int LoggingPts = 15; // audit log 10 + Log Analytics 5
    public const int HygienePts = 15; // expiry set 8 + nothing expired 5 + nothing due soon 2
    public const int ExtrasPts  = 5;  // platform flags off 2 + 90-day retention 2 + premium 1

    public const string AccessCategory  = "Access control";
    public const string NetworkCategory = "Network exposure";
    public const string DataCategory    = "Data protection";
    public const string LoggingCategory = "Logging & monitoring";
    public const string HygieneCategory = "Secret & certificate hygiene";
    public const string ExtrasCategory  = "Hardening extras";

    /// <summary>Items expiring within this window cost the "nothing due soon" points.</summary>
    public static readonly TimeSpan ExpiryWarningWindow = TimeSpan.FromDays(30);

    /// <summary>Computes and stores one rating per vault on the scan result.</summary>
    public static void RateAll(KeyVaultScanResult result, DateTimeOffset? now = null) =>
        result.Ratings = result.Vaults.Select(v => Rate(v, now)).ToList();

    /// <summary>Grade letter for a raw 0-100 score, before caps.</summary>
    public static string GradeForScore(int score) => score switch
    {
        >= 90 => "A",
        >= 75 => "B",
        >= 60 => "C",
        >= 45 => "D",
        >= 30 => "E",
        _ => "F"
    };

    public static string LabelForGrade(string grade) => grade switch
    {
        "A" => "Excellent",
        "B" => "Good",
        "C" => "Average",
        "D" => "Below Average",
        "E" => "Poor",
        _ => "Unacceptable"
    };

    /// <summary>Traffic-light colour for a grade (hex, with leading '#'). Green to dark red.</summary>
    public static string ColorForGrade(string grade) => grade switch
    {
        "A" => "#388E3C",
        "B" => "#7CB342",
        "C" => "#FBC02D",
        "D" => "#F57C00",
        "E" => "#E64A19",
        _ => "#C62828"
    };

    /// <summary>The A-F legend shown in the app and in the reports.</summary>
    public static readonly (string Grade, string Label, string Description)[] Legend =
    [
        ("A", "EXCELLENT", "Outstanding — exceeds expectations"),
        ("B", "GOOD", "Above average — meets most expectations"),
        ("C", "AVERAGE", "Satisfactory — meets basic expectations"),
        ("D", "BELOW AVERAGE", "Below expectations — needs improvement"),
        ("E", "POOR", "Far below expectations — significant improvement needed"),
        ("F", "UNACCEPTABLE", "Unacceptable — does not meet minimum requirements"),
    ];

    /// <summary>The worse (further down the alphabet) of two grades.</summary>
    public static string WorstGrade(string a, string b) =>
        string.CompareOrdinal(a, b) >= 0 ? a : b;

    /// <summary>Overall grade for a set of ratings: the weakest vault sets the grade.</summary>
    public static KeyVaultRating? Worst(IEnumerable<KeyVaultRating> ratings) =>
        ratings.OrderByDescending(r => r.Grade, StringComparer.Ordinal).ThenBy(r => r.Score).FirstOrDefault();

    // ── The engine ───────────────────────────────────────────────────────────

    public static KeyVaultRating Rate(KeyVaultInfo v, DateTimeOffset? nowOverride = null)
    {
        var now = nowOverride ?? DateTimeOffset.UtcNow;
        var rating = new KeyVaultRating { TargetId = v.Id, TargetName = v.Name, SubscriptionId = v.SubscriptionId };

        // Caps collected as (key, max grade, reason); improvements may lift one by key.
        var caps = new List<(string Key, string MaxGrade, string Reason)>();
        var improvements = new List<(KeyVaultImprovement Item, string? LiftsCapKey)>();

        void Improve(string action, int points, string? liftsCapKey = null)
        {
            if (points > 0)
                improvements.Add((new KeyVaultImprovement { Action = action, PointsGained = points }, liftsCapKey));
        }

        // ── 1. Access control (25) ───────────────────────────────────────────
        var access = new KeyVaultRatingCategory { Name = AccessCategory, Possible = AccessPts };
        var policies = v.AccessPolicies;
        if (v.EnableRbacAuthorization)
        {
            access.Earned = AccessPts;
            access.Details.Add("Azure RBAC permission model: access is governed by role assignments, not vault access policies.");
            if (policies.Count > 0)
                access.Details.Add($"{policies.Count} legacy access polic{(policies.Count == 1 ? "y" : "ies")} remain but are ignored in RBAC mode.");
        }
        else
        {
            access.Details.Add($"Legacy access-policy model with {policies.Count} polic{(policies.Count == 1 ? "y" : "ies")}.");
            Improve($"Switch '{v.Name}' to the Azure RBAC permission model and replace its {policies.Count} access polic{(policies.Count == 1 ? "y" : "ies")} with role assignments.", 15);

            var broad = policies.Where(p => p.IsBroad).ToList();
            var deduction = Math.Min(10, broad.Count * 3 + Math.Max(0, policies.Count - 5));
            access.Earned = 10 - deduction;
            if (broad.Count > 0)
                access.Details.Add($"{broad.Count} polic{(broad.Count == 1 ? "y grants" : "ies grant")} purge or wildcard ('all') permissions.");
            if (policies.Count > 5)
                access.Details.Add("More than five access policies — hard to review for least privilege.");
            if (deduction == 0)
                access.Details.Add("No access policy grants purge or wildcard permissions.");
            else
                Improve($"Tighten the access policies on '{v.Name}': remove purge and 'all' permissions and consolidate principals ({broad.Count} over-permissive, {policies.Count} in total).", deduction);
        }
        rating.Categories.Add(access);

        // ── 2. Network exposure (20) ─────────────────────────────────────────
        var network = new KeyVaultRatingCategory { Name = NetworkCategory, Possible = NetworkPts };
        if (v.IsPublicAccessDisabled)
        {
            network.Earned += 15;
            network.Details.Add("Public network access is disabled; the vault is reachable only through private endpoints.");
        }
        else if (v.HasFirewallDeny)
        {
            network.Earned += 12;
            var bypass = string.IsNullOrEmpty(v.NetworkBypass) ? "" : $", bypass: {v.NetworkBypass}";
            network.Details.Add($"Firewall denies by default: {v.IpRules.Count} IP rule(s), {v.VirtualNetworkRuleCount} virtual network rule(s){bypass}.");
            Improve($"Disable public network access on '{v.Name}' once every client reaches it through a private endpoint.", 3);
        }
        else
        {
            network.Details.Add("Public network access is enabled and the firewall allows all networks.");
            caps.Add(("public", "C", "The vault accepts requests from any network — only credentials stand between the internet and its secrets."));
            Improve($"Restrict network access on '{v.Name}': set the firewall default action to Deny with the required IP ranges and virtual networks, or disable public network access.", 12, "public");
        }

        if (v.HasPrivateEndpoint)
        {
            network.Earned += 5;
            network.Details.Add($"{v.PrivateEndpointNames.Count} private endpoint(s): {string.Join(", ", v.PrivateEndpointNames)}.");
        }
        else
        {
            network.Details.Add("No private endpoint.");
            Improve($"Add a private endpoint for '{v.Name}' so clients reach it over the virtual network.", 5);
        }
        rating.Categories.Add(network);

        // ── 3. Data protection (20) ──────────────────────────────────────────
        var data = new KeyVaultRatingCategory { Name = DataCategory, Possible = DataPts };
        switch (v.EnableSoftDelete)
        {
            case true:
                data.Earned += 8;
                data.Details.Add($"Soft delete is on ({v.SoftDeleteRetentionInDays ?? 90}-day retention).");
                break;
            case null:
                data.Earned += 4;
                data.Details.Add("Soft delete state is not reported — half points awarded.");
                break;
            case false:
                data.Details.Add("Soft delete is off.");
                caps.Add(("softdelete", "C", "Soft delete is off — deleted secrets, keys, certificates and the vault itself are gone immediately, with no recovery window."));
                Improve($"Enable soft delete on '{v.Name}' (it cannot be turned off again).", 8, "softdelete");
                break;
        }
        if (v.EnablePurgeProtection)
        {
            data.Earned += 12;
            data.Details.Add("Purge protection is on: nothing can be permanently deleted before the retention period ends.");
        }
        else
        {
            data.Details.Add("Purge protection is off.");
            caps.Add(("purge", "B", "Purge protection is off — a soft-deleted vault or item can be purged immediately, which defeats soft delete."));
            Improve($"Enable purge protection on '{v.Name}' (irreversible).", 12, "purge");
        }
        rating.Categories.Add(data);

        // ── 4. Logging & monitoring (15) ─────────────────────────────────────
        var logging = new KeyVaultRatingCategory { Name = LoggingCategory, Possible = LoggingPts };
        switch (v.AuditLogsEnabled)
        {
            case true:
                logging.Earned += 10;
                logging.Details.Add("AuditEvent diagnostic logging is enabled.");
                break;
            case null:
                logging.Earned += 5;
                logging.Details.Add("Logging state could not be determined — half points awarded.");
                break;
            case false:
                logging.Details.Add("AuditEvent diagnostic logging is disabled.");
                caps.Add(("nologs", "B", "Audit logging is off — nobody can see who read or changed which secret."));
                Improve($"Enable the AuditEvent diagnostic log on '{v.Name}'.", 10, "nologs");
                break;
        }
        if (v.LogDestinations.Any(d => d.StartsWith("Log Analytics", StringComparison.OrdinalIgnoreCase)))
        {
            logging.Earned += 5;
            logging.Details.Add("Logs flow to a Log Analytics workspace.");
        }
        else
        {
            logging.Details.Add("Logs do not reach a Log Analytics workspace, so access cannot be queried or alerted on.");
            Improve("Send the audit log to a Log Analytics workspace so access can be queried and alerted on.", 5);
        }
        rating.Categories.Add(logging);

        // ── 5. Secret & certificate hygiene (15) ─────────────────────────────
        var hygiene = new KeyVaultRatingCategory { Name = HygieneCategory, Possible = HygienePts };
        if (v.Inventory is null)
        {
            hygiene.Earned = 8;
            hygiene.Details.Add($"Secrets, keys and certificates could not be listed ({v.InventoryError ?? "unknown reason"}) — partial credit awarded.");
        }
        else
        {
            var items = v.Inventory.Rated;
            var disabled = v.Inventory.DisabledCount;
            if (items.Count == 0)
            {
                hygiene.Earned = HygienePts;
                hygiene.Details.Add(disabled > 0
                    ? $"No enabled secrets, keys or certificates ({disabled} disabled)."
                    : "The vault holds no secrets, keys or certificates.");
            }
            else
            {
                var withExpiry = items.Count(i => i.Expires.HasValue);
                var expiryPts = (int)Math.Round(8.0 * withExpiry / items.Count);
                if (withExpiry > 0 && withExpiry < items.Count) expiryPts = Math.Clamp(expiryPts, 1, 7);
                hygiene.Earned += expiryPts;
                hygiene.Details.Add($"{withExpiry} of {items.Count} enabled item(s) have an expiry date{(disabled > 0 ? $"; {disabled} disabled item(s) ignored" : "")}.");
                if (withExpiry < items.Count)
                {
                    var missing = items.Where(i => !i.Expires.HasValue).ToList();
                    Improve($"Set an expiry date on the {missing.Count} item(s) without one in '{v.Name}' ({Sample(missing)}).", 8 - expiryPts);
                }

                var expired = items.Where(i => i.IsExpired(now)).ToList();
                if (expired.Count == 0)
                {
                    hygiene.Earned += 5;
                    hygiene.Details.Add("Nothing has passed its expiry date.");
                }
                else
                {
                    hygiene.Details.Add($"{expired.Count} enabled item(s) have expired: {Sample(expired)}.");
                    caps.Add(("expired", "B", $"{expired.Count} enabled item(s) have passed their expiry date but remain usable: {Sample(expired)}."));
                    Improve($"Rotate or disable the {expired.Count} expired item(s) in '{v.Name}' ({Sample(expired)}).", 5, "expired");
                }

                var soon = items.Where(i => i.ExpiresWithin(now, ExpiryWarningWindow)).ToList();
                if (soon.Count == 0)
                {
                    hygiene.Earned += 2;
                    hygiene.Details.Add($"Nothing expires within {ExpiryWarningWindow.Days} days.");
                }
                else
                {
                    hygiene.Details.Add($"{soon.Count} item(s) expire within {ExpiryWarningWindow.Days} days: {Sample(soon)}.");
                    Improve($"Renew the {soon.Count} item(s) in '{v.Name}' expiring within {ExpiryWarningWindow.Days} days ({Sample(soon)}).", 2);
                }
            }
        }
        rating.Categories.Add(hygiene);

        // ── 6. Hardening extras (5) ──────────────────────────────────────────
        var extras = new KeyVaultRatingCategory { Name = ExtrasCategory, Possible = ExtrasPts };
        if (v.PlatformFlagCount == 0)
        {
            extras.Earned += 2;
            extras.Details.Add("Not enabled for VM deployment, template deployment or disk encryption.");
        }
        else
        {
            extras.Details.Add($"Enabled for {string.Join(", ", v.PlatformFlagNames)}.");
            Improve($"Turn off the {v.PlatformFlagCount} platform access flag(s) on '{v.Name}' ({string.Join(", ", v.PlatformFlagNames)}) unless that integration is in use.", 2);
        }

        var retention = v.SoftDeleteRetentionInDays ?? 90;
        if (retention >= 90)
        {
            extras.Earned += 2;
            extras.Details.Add($"Soft-delete retention is {retention} days.");
        }
        else
        {
            extras.Details.Add($"Soft-delete retention is only {retention} days.");
            Improve($"Raise the soft-delete retention of '{v.Name}' from {retention} to 90 days.", 2);
        }

        if (v.IsPremium)
        {
            extras.Earned += 1;
            extras.Details.Add("Premium SKU: HSM-protected keys available.");
        }
        else
        {
            extras.Details.Add("Standard SKU (software-protected keys).");
            Improve($"Move '{v.Name}' to the Premium SKU if its keys protect sensitive data (HSM-backed keys).", 1);
        }
        rating.Categories.Add(extras);

        // ── Score, caps and grade ────────────────────────────────────────────
        rating.Score = rating.Categories.Sum(c => c.Earned);

        var scoreGrade = GradeForScore(rating.Score);
        var finalGrade = caps.Aggregate(scoreGrade, (g, cap) => WorstGrade(g, cap.MaxGrade));

        rating.Grade = finalGrade;
        rating.GradeLabel = LabelForGrade(finalGrade);
        rating.CapReason = finalGrade != scoreGrade
            ? caps.Where(c => c.MaxGrade == finalGrade).Select(c => c.Reason).FirstOrDefault()
            : null;

        // ── Resulting grade per improvement (score + points, minus any lifted cap) ──
        foreach (var (item, liftsCapKey) in improvements)
        {
            var newScore = Math.Min(100, rating.Score + item.PointsGained);
            var remainingCaps = caps.Where(c => c.Key != liftsCapKey);
            item.ResultingGrade = remainingCaps.Aggregate(GradeForScore(newScore), (g, cap) => WorstGrade(g, cap.MaxGrade));
        }
        rating.Improvements = improvements
            .Select(i => i.Item)
            .OrderByDescending(i => i.PointsGained)
            .ToList();

        return rating;
    }

    /// <summary>Up to three item names, e.g. "secret 'db-password', certificate 'www-contoso-com' (+2 more)".</summary>
    internal static string Sample(IReadOnlyList<VaultItemInfo> items)
    {
        var shown = items.Take(3).Select(i => $"{i.KindLabel.ToLowerInvariant()} '{i.Name}'");
        var more = items.Count > 3 ? $" (+{items.Count - 3} more)" : "";
        return string.Join(", ", shown) + more;
    }
}
