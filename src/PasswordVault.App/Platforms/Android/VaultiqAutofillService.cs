using System.Runtime.Versioning;
using Android.App;
using Android.App.Assist;
using Android.Content;
using Android.OS;
using Android.Service.Autofill;
using Android.Text;
using Android.Views;
using Android.Views.Autofill;
using Android.Widget;
using PasswordVault.App.Services;
using PasswordVault.Core.Models;

namespace PasswordVault.App.Platforms.Android;

[SupportedOSPlatform("android26.0")]
[Service(
    Name = "com.vaultiq.app.VaultiqAutofillService",
    Label = "Vaultiq",
    Permission = "android.permission.BIND_AUTOFILL_SERVICE",
    Exported = true)]
[IntentFilter(["android.service.autofill.AutofillService"])]
[MetaData("android.autofill", Resource = "@xml/autofill_service_config")]
public sealed class VaultiqAutofillService : AutofillService
{
    public override void OnFillRequest(
        FillRequest request,
        CancellationSignal cancellationSignal,
        FillCallback callback)
    {
        if (cancellationSignal.IsCanceled)
        {
            return;
        }

        var contexts = request.FillContexts;
        if (contexts is null || contexts.Count == 0)
        {
            callback.OnSuccess(null);
            return;
        }

        AssistStructure? structure = contexts[^1].Structure;
        if (structure is null)
        {
            callback.OnSuccess(null);
            return;
        }

        ParsedForm form = ParseAssistStructure(structure);
        if (form.UsernameId is null && form.PasswordId is null)
        {
            callback.OnSuccess(null);
            return;
        }

        var session = IPlatformApplication.Current?.Services.GetService<VaultSessionService>();
        if (session is null || !session.IsUnlocked)
        {
            if (session is null || !session.VaultExists)
            {
                callback.OnSuccess(null);
                return;
            }

            // Vault is locked: require authentication before exposing any entries.
            var authIntent = new Intent(this, typeof(AutofillAuthActivity));
            authIntent.PutExtra(AutofillAuthActivity.ExtraDomain, form.WebDomain ?? string.Empty);
            authIntent.PutExtra(AutofillAuthActivity.ExtraPackage, form.PackageName ?? string.Empty);

            PendingIntentFlags flags = PendingIntentFlags.CancelCurrent;
            if (OperatingSystem.IsAndroidVersionAtLeast(31))
            {
                flags |= PendingIntentFlags.Mutable;
            }

            PendingIntent? sender = PendingIntent.GetActivity(this, 1001, authIntent, flags);
            if (sender is null)
            {
                callback.OnSuccess(null);
                return;
            }

            var targetIds = new List<AutofillId>();
            if (form.UsernameId is not null) targetIds.Add(form.UsernameId);
            if (form.PasswordId is not null) targetIds.Add(form.PasswordId);

            RemoteViews authPresentation = BuildPresentation("Vaultiq", "Lås upp för att fylla i");
            FillResponse lockedResponse = new FillResponse.Builder()
                .SetAuthentication(targetIds.ToArray(), sender.IntentSender, authPresentation)
                .Build();

            callback.OnSuccess(lockedResponse);
            return;
        }

        FillResponse? response = BuildUnlockedFillResponse(this, session, form);
        callback.OnSuccess(response);
    }

    public override void OnSaveRequest(SaveRequest request, SaveCallback callback)
    {
        // Deliberately require explicit edits inside the authenticated app to avoid accidental saves.
        callback.OnSuccess();
    }

    internal static FillResponse? BuildUnlockedFillResponse(
        Context context,
        VaultSessionService session,
        ParsedForm form)
    {
        IReadOnlyList<VaultEntry> allEntries = session.GetActiveEntries(entryTypeFilter: VaultEntryType.Login);
        if (allEntries.Count == 0)
        {
            return null;
        }

        var ranked = RankEntriesForTarget(allEntries, form.WebDomain, form.PackageName)
            .Take(15)
            .ToList();

        if (ranked.Count == 0)
        {
            return null;
        }

        var builder = new FillResponse.Builder();
        foreach (VaultEntry entry in ranked)
        {
            RemoteViews presentation = BuildPresentation(
                string.IsNullOrWhiteSpace(entry.Title) ? "Vaultiq" : entry.Title,
                string.IsNullOrWhiteSpace(entry.Username) ? entry.Url : entry.Username);

            var dsBuilder = new Dataset.Builder(presentation);
            bool hasField = false;

            if (form.UsernameId is not null && !string.IsNullOrEmpty(entry.Username))
            {
                dsBuilder.SetValue(form.UsernameId, AutofillValue.ForText(entry.Username));
                hasField = true;
            }

            if (form.PasswordId is not null && !string.IsNullOrEmpty(entry.Password))
            {
                dsBuilder.SetValue(form.PasswordId, AutofillValue.ForText(entry.Password));
                hasField = true;
            }

            if (hasField)
            {
                builder.AddDataset(dsBuilder.Build());
            }
        }

        return builder.Build();
    }

    internal static IReadOnlyList<VaultEntry> RankEntriesForTarget(
        IReadOnlyList<VaultEntry> entries,
        string? webDomain,
        string? packageName)
    {
        string domain = (webDomain ?? string.Empty).Trim().ToLowerInvariant();
        string pkg = (packageName ?? string.Empty).Trim().ToLowerInvariant();

        return entries
            .OrderByDescending(e => ScoreMatch(e, domain, pkg))
            .ThenByDescending(e => e.IsFavorite)
            .ThenByDescending(e => e.UpdatedAtUtc)
            .ToList();
    }

    private static int ScoreMatch(VaultEntry entry, string domain, string packageName)
    {
        int score = 0;
        if (!string.IsNullOrEmpty(domain))
        {
            if (entry.Url.Contains(domain, StringComparison.OrdinalIgnoreCase)) score += 100;
            if (entry.Title.Contains(domain.Split('.')[0], StringComparison.OrdinalIgnoreCase)) score += 40;
        }

        if (!string.IsNullOrEmpty(packageName))
        {
            string[] parts = packageName.Split('.', StringSplitOptions.RemoveEmptyEntries);
            foreach (string part in parts.Where(p => p.Length >= 3 && p is not ("com" or "org" or "net" or "android" or "app")))
            {
                if (entry.Title.Contains(part, StringComparison.OrdinalIgnoreCase) ||
                    entry.Url.Contains(part, StringComparison.OrdinalIgnoreCase))
                {
                    score += 30;
                }
            }
        }

        return score;
    }

    private static RemoteViews BuildPresentation(string title, string subtitle)
    {
        var context = global::Android.App.Application.Context;
        int layoutId = context.Resources!.GetIdentifier("autofill_item", "layout", context.PackageName);
        int titleId = context.Resources.GetIdentifier("autofill_title", "id", context.PackageName);
        int subId = context.Resources.GetIdentifier("autofill_subtitle", "id", context.PackageName);

        var rv = new RemoteViews(context.PackageName, layoutId);
        rv.SetTextViewText(titleId, title);
        rv.SetTextViewText(subId, subtitle);
        return rv;
    }

    internal static ParsedForm ParseAssistStructure(AssistStructure structure)
    {
        var form = new ParsedForm();
        int nodes = structure.WindowNodeCount;
        for (int i = 0; i < nodes; i++)
        {
            AssistStructure.WindowNode? windowNode = structure.GetWindowNodeAt(i);
            if (windowNode?.RootViewNode is not null)
            {
                TraverseNode(windowNode.RootViewNode, form);
            }
        }
        return form;
    }

    private static void TraverseNode(AssistStructure.ViewNode node, ParsedForm form)
    {
        if (!string.IsNullOrEmpty(node.WebDomain) && string.IsNullOrEmpty(form.WebDomain))
        {
            form.WebDomain = node.WebDomain;
        }

        if (!string.IsNullOrEmpty(node.IdPackage) && string.IsNullOrEmpty(form.PackageName))
        {
            form.PackageName = node.IdPackage;
        }

        AutofillId? id = node.AutofillId;
        if (id is not null && node.AutofillType != AutofillType.None)
        {
            string[]? hints = node.GetAutofillHints();
            if (hints is not null)
            {
                foreach (string hint in hints)
                {
                    if (hint.Contains("password", StringComparison.OrdinalIgnoreCase))
                    {
                        form.PasswordId ??= id;
                    }
                    else if (hint.Contains("user", StringComparison.OrdinalIgnoreCase) ||
                             hint.Contains("email", StringComparison.OrdinalIgnoreCase))
                    {
                        form.UsernameId ??= id;
                    }
                }
            }

            InputTypes inputType = node.InputType;
            InputTypes variation = inputType & InputTypes.MaskVariation;
            if (variation is InputTypes.TextVariationPassword or
                InputTypes.TextVariationWebPassword or
                InputTypes.TextVariationVisiblePassword)
            {
                form.PasswordId ??= id;
            }
            else if (variation is InputTypes.TextVariationEmailAddress or
                     InputTypes.TextVariationWebEmailAddress)
            {
                form.UsernameId ??= id;
            }
            else if (form.UsernameId is null)
            {
                string hintText = (node.Hint ?? string.Empty).ToLowerInvariant();
                if (hintText.Contains("user") || hintText.Contains("email") ||
                    hintText.Contains("använd") || hintText.Contains("e-post") ||
                    hintText.Contains("login"))
                {
                    form.UsernameId = id;
                }
            }
        }

        int childCount = node.ChildCount;
        for (int i = 0; i < childCount; i++)
        {
            AssistStructure.ViewNode? child = node.GetChildAt(i);
            if (child is not null)
            {
                TraverseNode(child, form);
            }
        }
    }

    internal sealed class ParsedForm
    {
        public AutofillId? UsernameId { get; set; }
        public AutofillId? PasswordId { get; set; }
        public string? WebDomain { get; set; }
        public string? PackageName { get; set; }
    }
}
