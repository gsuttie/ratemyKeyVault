using RateMyKeyVault.Models;
using RateMyKeyVault.Services;
using Xunit;

namespace RateMyKeyVault.Tests;

/// <summary>Scoring reference cases: every category, every cap, and the improvement maths.</summary>
public class KeyVaultRatingServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 10, 21, 12, 0, 0, TimeSpan.Zero);
    private const string VaultId = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1";

    /// <summary>A vault that earns full marks in every category.</summary>
    private static KeyVaultInfo PerfectVault() => new()
    {
        Id = VaultId, Name = "kv1", SubscriptionId = "s1", ResourceGroup = "rg", Location = "westeurope", SkuName = "premium",
        VaultUri = "https://kv1.vault.azure.net/",
        EnableRbacAuthorization = true, EnableSoftDelete = true, EnablePurgeProtection = true, SoftDeleteRetentionInDays = 90,
        PublicNetworkAccess = "Disabled", NetworkDefaultAction = "Deny", PrivateEndpointNames = ["pe-kv1"],
        AuditLogsEnabled = true, LogDestinations = ["Log Analytics: law"],
        Inventory = new KeyVaultInventory
        {
            Items =
            [
                Item(VaultItemKind.Secret, "db", Now.AddDays(100)),
                Item(VaultItemKind.Key, "cmk", Now.AddDays(400)),
                Item(VaultItemKind.Certificate, "tls", Now.AddDays(200)),
                Item(VaultItemKind.Key, "tls", Now.AddDays(200), managed: true),
                Item(VaultItemKind.Secret, "tls", Now.AddDays(200), managed: true),
            ]
        }
    };

    private static VaultItemInfo Item(VaultItemKind kind, string name, DateTimeOffset? expires, bool enabled = true, bool managed = false) =>
        new() { Kind = kind, Name = name, Id = $"https://kv1.vault.azure.net/{kind.ToString().ToLowerInvariant()}s/{name}", Expires = expires, Enabled = enabled, Managed = managed };

    private static AccessPolicyInfo Policy(params string[] secretPermissions) =>
        new() { ObjectId = Guid.NewGuid().ToString(), SecretPermissions = secretPermissions.ToList() };

    private static int Earned(KeyVaultRating r, string category) => r.Categories.Single(c => c.Name == category).Earned;

    // ── Reference cases ──────────────────────────────────────────────────────

    [Fact]
    public void FullyConfiguredVault_ScoresHundred_GradeA()
    {
        var rating = KeyVaultRatingService.Rate(PerfectVault(), Now);

        Assert.Equal(100, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Equal("Excellent", rating.GradeLabel);
        Assert.Null(rating.CapReason);
        Assert.Empty(rating.Improvements);
        Assert.Equal(100, rating.Categories.Sum(c => c.Possible));
        Assert.Equal(6, rating.Categories.Count);
    }

    [Fact]
    public void ManagedCertificateKeyAndSecret_AreNotRatedTwice()
    {
        var v = PerfectVault();
        // The managed pair has no expiry in some API shapes; it must not cost points.
        foreach (var i in v.Inventory!.Items.Where(i => i.Managed)) i.Expires = null;

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(15, Earned(rating, KeyVaultRatingService.HygieneCategory));
        Assert.Contains("3 of 3", rating.Categories.Single(c => c.Name == KeyVaultRatingService.HygieneCategory).Details[0]);
    }

    [Fact]
    public void PublicNetworkOpen_IsCappedAtC_AndTheFixLiftsIt()
    {
        var v = PerfectVault();
        v.PublicNetworkAccess = "Enabled";
        v.NetworkDefaultAction = "Allow";

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(85, rating.Score);          // loses the 15 restriction points, keeps the private endpoint 5
        Assert.Equal("C", rating.Grade);
        Assert.Contains("any network", rating.CapReason);
        var fix = rating.Improvements.Single(i => i.Action.Contains("Deny"));
        Assert.Equal(12, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void FirewallDeny_WithoutDisablingPublicAccess_LosesThreePoints_NoCap()
    {
        var v = PerfectVault();
        v.PublicNetworkAccess = "Enabled";
        v.NetworkDefaultAction = "Deny";
        v.IpRules = ["203.0.113.0/24"];

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(97, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Null(rating.CapReason);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 3 && i.Action.Contains("Disable public network access"));
        Assert.Contains("1 IP rule(s)", rating.Categories.Single(c => c.Name == KeyVaultRatingService.NetworkCategory).Details[0]);
    }

    [Fact]
    public void NoPrivateEndpoint_LosesFivePoints()
    {
        var v = PerfectVault();
        v.PrivateEndpointNames = [];

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(95, rating.Score);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 5 && i.Action.Contains("private endpoint"));
    }

    [Fact]
    public void SoftDeleteOff_IsCappedAtC()
    {
        var v = PerfectVault();
        v.EnableSoftDelete = false;
        v.EnablePurgeProtection = false;   // cannot be on without soft delete

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(80, rating.Score);
        Assert.Equal("C", rating.Grade);
        Assert.Contains("Soft delete is off", rating.CapReason);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 8 && i.Action.Contains("soft delete"));
        Assert.Contains(rating.Improvements, i => i.PointsGained == 12 && i.Action.Contains("purge protection"));
    }

    [Fact]
    public void SoftDeleteUnknown_AwardsHalfPoints_NoCap()
    {
        var v = PerfectVault();
        v.EnableSoftDelete = null;

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(96, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Null(rating.CapReason);
    }

    [Fact]
    public void PurgeProtectionOff_IsCappedAtB()
    {
        var v = PerfectVault();
        v.EnablePurgeProtection = false;

        var rating = KeyVaultRatingService.Rate(v, Now);

        // Losing the 12 purge points already makes 88 a B on score, so the B cap never has to bite on its own
        // and no cap reason is reported; the single improvement takes the vault straight back to A.
        Assert.Equal(88, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Null(rating.CapReason);
        var fix = rating.Improvements.Single();
        Assert.Contains("purge protection", fix.Action);
        Assert.Equal(12, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void Caps_StackToTheWorstGrade_AndEachFixReportsItsOwnResultingGrade()
    {
        var v = PerfectVault();
        v.Inventory!.Items.Add(Item(VaultItemKind.Secret, "old", Now.AddDays(-1)));   // → B cap, -5
        v.PublicNetworkAccess = "Enabled";
        v.NetworkDefaultAction = "Allow";                                             // → C cap, -15

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(80, rating.Score);          // B on score, held at C by the network cap
        Assert.Equal("C", rating.Grade);
        Assert.Contains("any network", rating.CapReason);

        // Fixing the network alone gives 92 points (A on score), but the expired-items cap still holds it at B.
        Assert.Equal("B", rating.Improvements.Single(i => i.Action.Contains("Deny")).ResultingGrade);
        // Rotating the expired secret alone gives 85 points (B on score); the network cap still applies.
        Assert.Equal("C", rating.Improvements.Single(i => i.Action.Contains("expired")).ResultingGrade);
    }

    [Fact]
    public void LoggingDisabled_LosesLoggingPoints_AndCannotExceedB()
    {
        var v = PerfectVault();
        v.AuditLogsEnabled = false;
        v.LogDestinations = [];

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(85, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 10 && i.Action.Contains("AuditEvent"));
        Assert.Contains(rating.Improvements, i => i.PointsGained == 5 && i.Action.Contains("Log Analytics"));
    }

    [Fact]
    public void LoggingUnknown_AwardsHalfPoints_NoCap()
    {
        var v = PerfectVault();
        v.AuditLogsEnabled = null;

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(95, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Null(rating.CapReason);
    }

    [Fact]
    public void LegacyAccessPolicies_LoseRbacPoints_CleanPoliciesKeepLeastPrivilege()
    {
        var v = PerfectVault();
        v.EnableRbacAuthorization = false;
        v.AccessPolicies = [Policy("get", "list"), Policy("get")];

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(10, Earned(rating, KeyVaultRatingService.AccessCategory));
        Assert.Equal(85, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Null(rating.CapReason);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 15 && i.Action.Contains("RBAC"));
    }

    [Fact]
    public void BroadAccessPolicies_DeductThreeEach_AndCrowdingDeductsMore()
    {
        var v = PerfectVault();
        v.EnableRbacAuthorization = false;
        v.AccessPolicies = [Policy("all"), Policy("get", "purge"), Policy("get"), Policy("get"), Policy("get"), Policy("get"), Policy("get")];

        var rating = KeyVaultRatingService.Rate(v, Now);

        // 2 broad * 3 + (7 - 5) crowding = 8 → 2 least-privilege points left.
        Assert.Equal(2, Earned(rating, KeyVaultRatingService.AccessCategory));
        Assert.Contains(rating.Improvements, i => i.PointsGained == 8 && i.Action.Contains("Tighten"));
    }

    [Fact]
    public void RbacMode_IgnoresLeftoverAccessPolicies()
    {
        var v = PerfectVault();
        v.AccessPolicies = [Policy("all")];

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(100, rating.Score);
        Assert.Contains("ignored", rating.Categories.Single(c => c.Name == KeyVaultRatingService.AccessCategory).Details[1]);
    }

    [Fact]
    public void ExpiredItems_AreCappedAtB()
    {
        var v = PerfectVault();
        v.Inventory!.Items.Add(Item(VaultItemKind.Secret, "old", Now.AddDays(-1)));

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(95, rating.Score);
        Assert.Equal("B", rating.Grade);
        Assert.Contains("secret 'old'", rating.CapReason);
        var fix = rating.Improvements.Single(i => i.Action.Contains("expired"));
        Assert.Equal(5, fix.PointsGained);
        Assert.Equal("A", fix.ResultingGrade);
    }

    [Fact]
    public void DisabledExpiredItems_DoNotCount()
    {
        var v = PerfectVault();
        v.Inventory!.Items.Add(Item(VaultItemKind.Secret, "old", Now.AddDays(-1), enabled: false));

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(100, rating.Score);
        Assert.Contains("1 disabled item(s) ignored", rating.Categories.Single(c => c.Name == KeyVaultRatingService.HygieneCategory).Details[0]);
    }

    [Fact]
    public void ItemsWithoutExpiry_LoseProRatedPoints_ButNeverAllWhileSomeHaveOne()
    {
        var v = PerfectVault();
        v.Inventory!.Items.Add(Item(VaultItemKind.Secret, "a", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "b", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "c", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "d", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "e", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "f", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "g", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "h", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "i", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "j", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "k", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "l", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "m", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "n", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "o", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "p", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "q", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "r", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "s", null));
        v.Inventory.Items.Add(Item(VaultItemKind.Secret, "t", null));

        var rating = KeyVaultRatingService.Rate(v, Now);

        // 3 of 23 have an expiry → round(8 * 3/23) = 1, clamped to the 1..7 band.
        Assert.Equal(1 + 5 + 2, Earned(rating, KeyVaultRatingService.HygieneCategory));
        Assert.Contains(rating.Improvements, i => i.PointsGained == 7 && i.Action.Contains("expiry date") && i.Action.Contains("+17 more"));
    }

    [Fact]
    public void ItemsExpiringSoon_LoseTwoPoints()
    {
        var v = PerfectVault();
        v.Inventory!.Items.Add(Item(VaultItemKind.Certificate, "soon", Now.AddDays(10)));

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(98, rating.Score);
        Assert.Contains(rating.Improvements, i => i.PointsGained == 2 && i.Action.Contains("certificate 'soon'"));
    }

    [Fact]
    public void UnreadableInventory_GetsPartialCredit_NoImprovement()
    {
        var v = PerfectVault();
        v.Inventory = null;
        v.InventoryError = "the vault firewall blocks this machine's address";

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(8, Earned(rating, KeyVaultRatingService.HygieneCategory));
        Assert.Equal(93, rating.Score);
        Assert.Equal("A", rating.Grade);
        Assert.Empty(rating.Improvements);
        Assert.Contains("firewall", rating.Categories.Single(c => c.Name == KeyVaultRatingService.HygieneCategory).Details[0]);
    }

    [Fact]
    public void EmptyVault_GetsFullHygienePoints()
    {
        var v = PerfectVault();
        v.Inventory = new KeyVaultInventory();

        Assert.Equal(100, KeyVaultRatingService.Rate(v, Now).Score);
    }

    [Fact]
    public void MissingExtras_LoseFivePoints()
    {
        var v = PerfectVault();
        v.EnabledForDeployment = true;
        v.SoftDeleteRetentionInDays = 7;
        v.SkuName = "standard";

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal(95, rating.Score);
        Assert.Equal(0, Earned(rating, KeyVaultRatingService.ExtrasCategory));
        Assert.Equal(3, rating.Improvements.Count);
        Assert.Contains(rating.Improvements, i => i.Action.Contains("VM deployment"));
        Assert.Contains(rating.Improvements, i => i.Action.Contains("from 7 to 90"));
    }

    [Fact]
    public void RetentionAbsent_IsTreatedAsTheNinetyDayDefault()
    {
        var v = PerfectVault();
        v.SoftDeleteRetentionInDays = null;

        Assert.Equal(100, KeyVaultRatingService.Rate(v, Now).Score);
    }

    [Fact]
    public void EverythingWrong_IsF_WithImprovementsSortedByPoints()
    {
        var v = new KeyVaultInfo
        {
            Id = VaultId, Name = "kv-bad", SubscriptionId = "s1", SkuName = "standard",
            EnableRbacAuthorization = false, EnableSoftDelete = false, EnablePurgeProtection = false, SoftDeleteRetentionInDays = 7,
            PublicNetworkAccess = "Enabled", NetworkDefaultAction = "Allow", EnabledForDeployment = true,
            AccessPolicies = [Policy("all"), Policy("all"), Policy("all"), Policy("all")],
            AuditLogsEnabled = false,
            Inventory = new KeyVaultInventory { Items = [Item(VaultItemKind.Secret, "x", null), Item(VaultItemKind.Secret, "y", Now.AddDays(-5))] }
        };

        var rating = KeyVaultRatingService.Rate(v, Now);

        Assert.Equal("F", rating.Grade);
        Assert.True(rating.Score < 30);
        var points = rating.Improvements.Select(i => i.PointsGained).ToList();
        Assert.Equal(points.OrderByDescending(p => p), points);
        Assert.True(rating.Improvements.Count >= 8);
        // No single fix can lift a vault this bad above F's neighbours; each resulting grade is still a valid letter.
        Assert.All(rating.Improvements, i => Assert.Matches("^[A-F]$", i.ResultingGrade));
    }

    [Fact]
    public void RateAll_ProducesOneRatingPerVault_AndMergePreservesThem()
    {
        var result = new KeyVaultScanResult { Vaults = [PerfectVault(), PerfectVault()], SubscriptionIds = ["s1"] };
        KeyVaultRatingService.RateAll(result, Now);
        Assert.Equal(2, result.Ratings.Count);
        Assert.All(result.Ratings, r => Assert.Equal("A", r.Grade));

        var merged = new KeyVaultScanResult { SubscriptionIds = ["s1"] };
        merged.Merge(result);
        Assert.Equal(2, merged.Ratings.Count);
        Assert.Single(merged.SubscriptionIds);
    }

    [Theory]
    [InlineData(95, "A")]
    [InlineData(90, "A")]
    [InlineData(89, "B")]
    [InlineData(75, "B")]
    [InlineData(60, "C")]
    [InlineData(45, "D")]
    [InlineData(30, "E")]
    [InlineData(29, "F")]
    [InlineData(0, "F")]
    public void GradeBands_MatchTheLegend(int score, string expected) =>
        Assert.Equal(expected, KeyVaultRatingService.GradeForScore(score));

    [Fact]
    public void Worst_PicksTheLowestGrade()
    {
        var a = new KeyVaultRating { Grade = "A", Score = 100 };
        var c = new KeyVaultRating { Grade = "C", Score = 80 };
        var c2 = new KeyVaultRating { Grade = "C", Score = 60 };
        Assert.Same(c2, KeyVaultRatingService.Worst([a, c, c2]));
        Assert.Null(KeyVaultRatingService.Worst([]));
    }

    [Fact]
    public void Legend_CoversAllSixGrades_WithDistinctColours()
    {
        Assert.Equal(["A", "B", "C", "D", "E", "F"], KeyVaultRatingService.Legend.Select(l => l.Grade).ToArray());
        Assert.Equal(6, KeyVaultRatingService.Legend.Select(l => KeyVaultRatingService.ColorForGrade(l.Grade)).Distinct().Count());
    }
}
