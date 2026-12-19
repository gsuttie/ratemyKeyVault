using RateMyKeyVault.Models;
using RateMyKeyVault.Services.Reports;

namespace RateMyKeyVault.Services;

/// <summary>Everything the reports need that isn't in the scan result itself.</summary>
public sealed class KeyVaultReportContext
{
    public string CustomerName { get; init; } = "";
    public string TenantName { get; init; } = "";
    public string ReportAuthor { get; init; } = "";
    public DateTime ScanDate { get; init; } = DateTime.Now;
    public List<string> SubscriptionLines { get; init; } = new();
    public KeyVaultScanResult? Scan { get; init; }
    public DateTimeOffset? Now { get; init; }
}

/// <summary>Builds the summary and detailed-findings reports (as a ReportDoc).</summary>
public static class KeyVaultReportService
{
    public static byte[] SummaryDocx(KeyVaultReportContext ctx) => DocxReportRenderer.Render(BuildSummary(ctx));
    public static byte[] FindingsDocx(KeyVaultReportContext ctx) => DocxReportRenderer.Render(BuildFindings(ctx));
    public static string SummaryHtml(KeyVaultReportContext ctx) => HtmlReportRenderer.Render(BuildSummary(ctx));
    public static string FindingsHtml(KeyVaultReportContext ctx) => HtmlReportRenderer.Render(BuildFindings(ctx));

    public static string FileName(KeyVaultReportContext ctx, bool findings)
    {
        var customer = string.Concat((ctx.CustomerName ?? "").Where(c => char.IsLetterOrDigit(c) || c is '-' or '_'));
        if (string.IsNullOrEmpty(customer)) customer = "KeyVault";
        return $"{customer}-KeyVault-{(findings ? "Findings" : "Summary")}-{ctx.ScanDate:yyyyMMdd}.docx";
    }

    // ── Summary report ───────────────────────────────────────────────────────

    public static ReportDoc BuildSummary(KeyVaultReportContext ctx)
    {
        var now = ctx.Now ?? DateTimeOffset.UtcNow;
        var scan = ctx.Scan;
        var vaults = scan?.Vaults ?? [];
        var findings = scan?.Findings ?? [];

        int publicVaults = vaults.Count(v => v.IsPublicOpen);
        int legacyAccess = vaults.Count(v => !v.EnableRbacAuthorization);
        int noPurge = vaults.Count(v => !v.EnablePurgeProtection);
        int loggingGaps = vaults.Count(v => v.AuditLogsEnabled == false);
        int expired = vaults.Sum(v => v.Inventory?.Rated.Count(i => i.IsExpired(now)) ?? 0);
        int noExpiry = vaults.Sum(v => v.Inventory?.Rated.Count(i => !i.Expires.HasValue) ?? 0);
        int unreadable = vaults.Count(v => v.Inventory is null);

        var doc = new ReportDoc { Title = "Key Vault — Summary Report" };

        doc.H1("1. Document information");
        DocInfo(doc, ctx);

        doc.H1("2. Executive summary");
        if (scan is null)
        {
            doc.P("No scan data was available when this report was generated — rate some key vaults to populate the estate sections.");
        }
        else
        {
            var high = findings.Count(f => f.Severity == "High");
            var medium = findings.Count(f => f.Severity == "Medium");
            var info = findings.Count(f => f.Severity == "Info");
            doc.P($"The assessment covered {ctx.SubscriptionLines.Count} subscription(s) and rated {vaults.Count} key vault(s). " +
                  $"It produced {findings.Count} finding(s): {high} High, {medium} Medium and {info} Info.");
            var concerns = new List<string>();
            if (publicVaults > 0) concerns.Add($"{publicVaults} vault(s) accept requests from any network");
            if (legacyAccess > 0) concerns.Add($"{legacyAccess} vault(s) still use legacy access policies instead of Azure RBAC");
            if (noPurge > 0) concerns.Add($"{noPurge} vault(s) have no purge protection");
            if (loggingGaps > 0) concerns.Add($"{loggingGaps} vault(s) do not ship audit logs anywhere");
            if (expired > 0) concerns.Add($"{expired} secret(s), key(s) or certificate(s) have expired but are still enabled");
            if (noExpiry > 0) concerns.Add($"{noExpiry} item(s) have no expiry date");
            if (concerns.Count > 0) doc.P($"The most significant gaps: {string.Join("; ", concerns)}.");
            if (unreadable > 0) doc.P($"The contents of {unreadable} vault(s) could not be listed, so their expiry hygiene is rated with partial credit.");
        }
        doc.Note("This report is the output of a read-only scan; no changes were made to any Azure resource and no secret value was read.");

        doc.H1("3. Key Vault security rating");
        RatingSection(doc, ctx);

        doc.H1("4. Estate overview");
        doc.Table(["Metric", "Value"],
        [
            ["Key vaults rated", Count(scan, vaults.Count)],
            ["Vaults on Azure RBAC", Count(scan, vaults.Count(v => v.EnableRbacAuthorization))],
            ["Vaults open to all networks", Count(scan, publicVaults)],
            ["Vaults with a private endpoint", Count(scan, vaults.Count(v => v.HasPrivateEndpoint))],
            ["Vaults without purge protection", Count(scan, noPurge)],
            ["Vaults without audit logging", Count(scan, loggingGaps)],
            ["Expired items still enabled", Count(scan, expired)],
            ["Items without an expiry date", Count(scan, noExpiry)],
            ["Total findings", Count(scan, findings.Count)],
        ], "No scan data available.");

        doc.H1("5. Findings summary");
        doc.Table(["Severity", "Category", "Finding", "Vault"],
            findings.OrderBy(f => KeyVaultFindingsBuilder.SeverityOrder(f.Severity)).Select(f => new[] { f.Severity, f.Category, f.Message, f.ResourceName }).ToList(),
            scan is null ? "No scan data available." : "No findings — every vault matches the checks performed.",
            findings.Select(f => new string?[] { SeverityColor(f.Severity), null, null, null }).ToList());

        doc.H1("6. Access & network posture");
        doc.Table(["Vault", "Access model", "Network", "Private endpoints", "Soft delete", "Purge protection"],
            vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).Select(v => new[]
            {
                v.Name, v.AccessModelLabel + (v.EnableRbacAuthorization ? "" : $" ({v.AccessPolicies.Count})"),
                v.NetworkLabel, v.PrivateEndpointNames.Count.ToString(),
                v.EnableSoftDelete switch { true => $"On ({v.SoftDeleteRetentionInDays ?? 90} days)", false => "Off", null => "Unknown" },
                v.EnablePurgeProtection ? "On" : "Off"
            }).ToList(),
            scan is null ? "No scan data available." : "No key vaults in scope.");

        doc.H1("7. Audit logging");
        doc.Table(["Vault", "AuditEvent log", "Destination(s)"],
            vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).Select(v => new[] { v.Name, LogState(v.AuditLogsEnabled), Destinations(v.LogDestinations) }).ToList(),
            scan is null ? "No scan data available." : "No key vaults in scope.");

        doc.H1("8. Secret, key & certificate expiry");
        doc.Table(["Vault", "Enabled items", "Without expiry", "Expired", $"Expiring within {KeyVaultRatingService.ExpiryWarningWindow.Days} days"],
            vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase).Select(v =>
            {
                if (v.Inventory is null) return new[] { v.Name, "not readable", "—", "—", "—" };
                var items = v.Inventory.Rated;
                return new[]
                {
                    v.Name, items.Count.ToString(), items.Count(i => !i.Expires.HasValue).ToString(),
                    items.Count(i => i.IsExpired(now)).ToString(), items.Count(i => i.ExpiresWithin(now, KeyVaultRatingService.ExpiryWarningWindow)).ToString()
                };
            }).ToList(),
            scan is null ? "No scan data available." : "No key vaults in scope.");

        doc.H1("9. Recommendations");
        var recs = new List<string>();
        foreach (var f in findings.Where(f => f.Severity == "High").Take(5))
            recs.Add($"{f.Message} ({f.ResourceName})");
        if (legacyAccess > 0)
            recs.Add($"Move the {legacyAccess} vault(s) on access policies to the Azure RBAC permission model with least-privilege role assignments.");
        if (publicVaults > 0)
            recs.Add($"Restrict the firewall and add private endpoints on the {publicVaults} vault(s) open to all networks.");
        if (noPurge > 0)
            recs.Add($"Enable purge protection on the {noPurge} vault(s) that lack it.");
        if (loggingGaps > 0)
            recs.Add($"Enable the AuditEvent diagnostic log, sent to Log Analytics, on the {loggingGaps} vault(s) currently not logging.");
        if (noExpiry > 0)
            recs.Add($"Set expiry dates on the {noExpiry} secret(s) and key(s) without one, and monitor expiry with Event Grid notifications.");
        if (recs.Count == 0)
            recs.Add("No immediate actions required — continue periodic scans to maintain the current posture.");
        doc.Bullets(recs.Distinct().Take(10));
        doc.Note("All recommendations are advisory. RateMyKeyVault does not modify vaults, access policies, network rules, diagnostic settings or stored items.");

        return doc;
    }

    // ── Detailed findings report ─────────────────────────────────────────────

    public static ReportDoc BuildFindings(KeyVaultReportContext ctx)
    {
        var now = ctx.Now ?? DateTimeOffset.UtcNow;
        var scan = ctx.Scan;
        var doc = new ReportDoc { Title = "Key Vault — Detailed Findings" };

        doc.H1("1. Document information");
        DocInfo(doc, ctx);

        doc.H1("2. Key Vault security rating");
        RatingSection(doc, ctx);

        doc.H1("3. Detailed findings");
        if (scan is null)
            doc.P("No scan data was available when this report was generated.");
        else if (scan.Findings.Count == 0)
            doc.P("No findings — every vault matches the checks performed.");
        else
            foreach (var group in scan.Findings.GroupBy(f => f.Severity).OrderBy(g => KeyVaultFindingsBuilder.SeverityOrder(g.Key)))
            {
                doc.P($"{group.Key} ({group.Count()})", bold: true, color: SeverityColor(group.Key));
                doc.Bullets(group.Select(f => $"{f.Category}: {f.Message} Fix: {f.Fix}"));
            }

        doc.H1("4. Key vault inventory");
        if (scan is null) doc.P("No scan data available.");
        else if (scan.Vaults.Count == 0) doc.P("No key vaults in scope.");
        else
            foreach (var v in scan.Vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
            {
                doc.P($"{v.Name} ({v.SkuLabel}, {v.Location})", bold: true);
                var settings = new List<string>
                {
                    $"Access model: {v.AccessModelLabel}",
                    $"Network: {v.NetworkLabel}" + (v.HasFirewallDeny ? $" ({v.IpRules.Count} IP rule(s), {v.VirtualNetworkRuleCount} VNet rule(s), bypass {Fallback(v.NetworkBypass, "none")})" : ""),
                    $"Private endpoints: {(v.HasPrivateEndpoint ? string.Join(", ", v.PrivateEndpointNames) : "none")}",
                    $"Soft delete: {v.EnableSoftDelete switch { true => "on", false => "off", null => "unknown" }} ({v.SoftDeleteRetentionInDays ?? 90} days)",
                    $"Purge protection: {(v.EnablePurgeProtection ? "on" : "off")}",
                    $"Audit log: {LogState(v.AuditLogsEnabled)}{DestSuffix(v.LogDestinations)}",
                    $"Platform access: {(v.PlatformFlagCount == 0 ? "none" : string.Join(", ", v.PlatformFlagNames))}"
                };
                doc.P(string.Join(" • ", settings));

                if (!v.EnableRbacAuthorization && v.AccessPolicies.Count > 0)
                    doc.Bullets(v.AccessPolicies.Select(p =>
                        $"Access policy for {p.Display}: keys [{string.Join(", ", p.KeyPermissions)}], secrets [{string.Join(", ", p.SecretPermissions)}], certificates [{string.Join(", ", p.CertificatePermissions)}]" +
                        (p.IsBroad ? " — OVER-PERMISSIVE" : "")));
            }

        doc.H1("5. Secrets, keys & certificates");
        if (scan is null) doc.P("No scan data available.");
        else if (scan.Vaults.Count == 0) doc.P("No key vaults in scope.");
        else
            foreach (var v in scan.Vaults.OrderBy(v => v.Name, StringComparer.OrdinalIgnoreCase))
            {
                doc.P(v.Name, bold: true);
                if (v.Inventory is null)
                {
                    doc.P($"Could not be listed: {v.InventoryError ?? "unknown reason"}.");
                    continue;
                }
                var inv = v.Inventory;
                doc.P($"{inv.Secrets.Count()} secret(s), {inv.Keys.Count()} key(s), {inv.Certificates.Count()} certificate(s); {inv.DisabledCount} disabled.");
                var rows = inv.Rated
                    .OrderBy(i => i.Expires ?? DateTimeOffset.MaxValue)
                    .Select(i => new[] { i.KindLabel, i.Name, i.Expires?.ToString("yyyy-MM-dd") ?? "none", ItemStatus(i, now) })
                    .ToList();
                var colors = inv.Rated
                    .OrderBy(i => i.Expires ?? DateTimeOffset.MaxValue)
                    .Select(i => new string?[] { null, null, null, ItemColor(i, now) })
                    .ToList();
                doc.Table(["Type", "Name", "Expires", "Status"], rows, "No enabled items.", colors);
            }

        return doc;
    }

    // ── Shared sections ──────────────────────────────────────────────────────

    private static void DocInfo(ReportDoc doc, KeyVaultReportContext ctx) =>
        doc.Table(null,
        [
            ["Customer", Fallback(ctx.CustomerName, "Unknown")],
            ["Prepared by", Fallback(ctx.ReportAuthor, "RateMyKeyVault")],
            ["Scan date", ctx.ScanDate.ToString("yyyy-MM-dd HH:mm")],
            ["Tenant", Fallback(ctx.TenantName, "Unknown")],
            ["Subscriptions in scope", ctx.SubscriptionLines.Count > 0 ? string.Join("\n", ctx.SubscriptionLines) : "None"],
            ["Generated by", "RateMyKeyVault — Azure Key Vault assessment (read-only)"],
        ], "", firstColHeader: true);

    private static void RatingSection(ReportDoc doc, KeyVaultReportContext ctx)
    {
        var ratings = ctx.Scan?.Ratings ?? [];
        if (ratings.Count == 0)
        {
            doc.P(ctx.Scan is null ? "No scan data available." : "No key vaults in scope — no rating produced.");
            doc.Legend();
            return;
        }

        var worst = KeyVaultRatingService.Worst(ratings)!;
        var avg = (int)Math.Round(ratings.Average(r => r.Score));
        doc.Grade(worst.Grade, worst.GradeLabel, ratings.Count == 1
            ? $"Key vault '{worst.TargetName}' scores {worst.Score}/100." + (worst.CapReason is null ? "" : $" Grade capped: {worst.CapReason}")
            : $"Set by the weakest vault '{worst.TargetName}' ({worst.Score}/100). Average score {avg}/100 across {ratings.Count} key vaults.");

        var rows = new List<string[]>();
        var colors = new List<string?[]>();
        foreach (var r in ratings.OrderBy(r => r.TargetName, StringComparer.OrdinalIgnoreCase))
        {
            rows.Add([r.TargetName, $"{r.Grade} — {r.GradeLabel}", $"{r.Score}/100", r.CapReason ?? r.Improvements.FirstOrDefault()?.Action ?? "No gaps identified."]);
            var c = KeyVaultRatingService.ColorForGrade(r.Grade);
            colors.Add([null, c, c, null]);
        }
        doc.Table(["Key vault", "Grade", "Score", "Biggest gap"], rows, "", colors);

        doc.P("Scoring model: Access control 25 · Network exposure 20 · Data protection 20 · Logging & monitoring 15 · Secret & certificate hygiene 15 · Hardening extras 5. " +
              "Grade bands: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 45, E ≥ 30, F < 30. Caps: public network open = max C; soft delete off = max C; purge protection off = max B; audit logging off = max B; expired items enabled = max B.");
        doc.Legend();

        var any = false;
        foreach (var r in ratings.OrderByDescending(r => r.Grade, StringComparer.Ordinal).ThenBy(r => r.TargetName, StringComparer.OrdinalIgnoreCase))
        {
            if (r.Improvements.Count == 0) continue;
            any = true;
            doc.P($"{r.TargetName} (grade {r.Grade}, {r.Score}/100)", bold: true, color: KeyVaultRatingService.ColorForGrade(r.Grade));
            doc.Bullets(r.Improvements.Select(i => $"+{i.PointsGained} pts — {i.Action}" +
                (KeyVaultRatingService.WorstGrade(i.ResultingGrade, r.Grade) != i.ResultingGrade ? $" (raises the grade to {i.ResultingGrade})" : "")));
        }
        if (!any) doc.P("No improvements required — every key vault in scope earns full marks.");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static string Fallback(string value, string fallback) => string.IsNullOrWhiteSpace(value) ? fallback : value;
    private static string Count(KeyVaultScanResult? scan, int count) => scan is null ? "—" : count.ToString();
    private static string LogState(bool? enabled) => enabled switch { true => "enabled", false => "disabled", null => "unknown" };
    private static string Destinations(List<string> d) => d.Count > 0 ? string.Join(", ", d) : "None";
    private static string DestSuffix(List<string> d) => d.Count > 0 ? $" → {string.Join(", ", d)}" : "";

    public static string ItemStatus(VaultItemInfo i, DateTimeOffset now) =>
        !i.Expires.HasValue ? "No expiry date"
        : i.IsExpired(now) ? "EXPIRED"
        : i.ExpiresWithin(now, KeyVaultRatingService.ExpiryWarningWindow) ? $"Expires in {(int)Math.Ceiling((i.Expires.Value - now).TotalDays)} day(s)"
        : "OK";

    public static string? ItemColor(VaultItemInfo i, DateTimeOffset now) =>
        !i.Expires.HasValue ? "#F57C00"
        : i.IsExpired(now) ? "#D32F2F"
        : i.ExpiresWithin(now, KeyVaultRatingService.ExpiryWarningWindow) ? "#F57C00"
        : "#2E7D32";

    public static string SeverityColor(string severity) => severity switch
    {
        "High" => "#D32F2F",
        "Medium" => "#F57C00",
        _ => "#1976D2"
    };
}
