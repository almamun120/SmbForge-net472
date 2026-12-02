using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class SettingRow
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    public string StateText { get; set; } = "";
    public Severity Level { get; set; } = Severity.Info;
    public string ActionText { get; set; } = "";
    public bool CanToggle { get; set; } = true;
    public bool IsOn { get; set; }
}

public sealed class AdvancedSharingViewModel : ViewModelBase
{
    private readonly IAdvancedSharingService _adv;
    private string _selectedProfile = "Private";
    private string _firewallSummary = "";
    private bool _loading;

    public AdvancedSharingViewModel(IAdvancedSharingService adv, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _adv = adv;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ToggleSettingCommand = new AsyncCommand(ToggleSettingAsync);
        MakePrivateCommand = new AsyncCommand(p => SetCategoryAsync(p, "Private"));
        MakePublicCommand = new AsyncCommand(p => SetCategoryAsync(p, "Public"));
        ToggleRuleCommand = new AsyncCommand(ToggleRuleAsync);
    }

    public override string Title => "Advanced Sharing";
    public IReadOnlyList<string> Profiles { get; } = new[] { "Private", "Domain", "Public" };
    public ObservableCollection<SettingRow> Settings { get; } = new();
    public ObservableCollection<NetworkProfileInfo> Networks { get; } = new();
    public ObservableCollection<FirewallRuleInfo> Rules { get; } = new();
    public string FirewallSummary { get => _firewallSummary; private set => Set(ref _firewallSummary, value); }

    public string SelectedProfile
    {
        get => _selectedProfile;
        set
        {
            if (Set(ref _selectedProfile, value) && !_loading) _ = RefreshAsync();
        }
    }

    public ICommand RefreshCommand { get; }
    public ICommand ToggleSettingCommand { get; }
    public ICommand MakePrivateCommand { get; }
    public ICommand MakePublicCommand { get; }
    public ICommand ToggleRuleCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private static (string Text, Severity Level) Describe(ToggleState s, int on, int total) => s switch
    {
        ToggleState.Enabled => ($"On ({on}/{total} rules)", Severity.Ok),
        ToggleState.Partial => ($"Partly on ({on}/{total} rules)", Severity.Warning),
        ToggleState.Disabled => ($"Off ({on}/{total} rules)", Severity.Info),
        _ => ("Not available for this profile", Severity.Info)
    };

    private async Task RefreshAsync()
    {
        _loading = true;
        try
        {
            await RunBusyAsync("Reading sharing settings...", async () =>
            {
                var snap = await _adv.GetSnapshotAsync(SelectedProfile);
                Settings.Clear();

                var (ndText, ndLevel) = Describe(snap.NetworkDiscovery, snap.NdEnabled, snap.NdTotal);
                Settings.Add(new SettingRow
                {
                    Id = "nd", Title = $"Network discovery ({snap.Profile} profile)",
                    Description = "Lets this PC see and be seen by other computers. Controlled through the 'Network Discovery' firewall rule group and discovery services.",
                    StateText = ndText, Level = ndLevel, IsOn = snap.NetworkDiscovery == ToggleState.Enabled,
                    CanToggle = snap.NetworkDiscovery != ToggleState.Unknown,
                    ActionText = snap.NetworkDiscovery == ToggleState.Enabled ? "Turn off" : "Turn on"
                });

                var (fpText, fpLevel) = Describe(snap.FilePrinterSharing, snap.FpsEnabled, snap.FpsTotal);
                string binding = snap.FileSharingBindingEnabled == null ? "" : snap.FileSharingBindingEnabled == true ? " Adapter binding: on." : " Adapter binding: OFF on at least one adapter (see SMB Repair).";
                Settings.Add(new SettingRow
                {
                    Id = "fps", Title = $"File and printer sharing ({snap.Profile} profile)",
                    Description = "Allows other computers to reach shared folders and printers (inbound SMB, ICMP echo, NetBIOS)." + binding,
                    StateText = fpText, Level = fpLevel, IsOn = snap.FilePrinterSharing == ToggleState.Enabled,
                    CanToggle = snap.FilePrinterSharing != ToggleState.Unknown,
                    ActionText = snap.FilePrinterSharing == ToggleState.Enabled ? "Turn off" : "Turn on"
                });

                Settings.Add(new SettingRow
                {
                    Id = "public", Title = "Public folder sharing",
                    Description = snap.PublicFolderConflict ?? "Shares C:\\Users\\Public as the SMB share 'Public' (Everyone: Read). Requires file and printer sharing to be on.",
                    StateText = snap.PublicFolderShared ? "On (share 'Public')" : "Off",
                    Level = snap.PublicFolderShared ? Severity.Warning : Severity.Ok, IsOn = snap.PublicFolderShared,
                    CanToggle = snap.PublicFolderConflict == null,
                    ActionText = snap.PublicFolderShared ? "Turn off" : "Turn on"
                });

                bool pw = snap.PasswordProtected != false;
                Settings.Add(new SettingRow
                {
                    Id = "pwd", Title = "Password protected sharing",
                    Description = "When on, people need a user name and password with a non-blank password. Turning it off allows blank-password network logons (registry LimitBlankPasswordUse).",
                    StateText = pw ? "On (recommended)" : "OFF", Level = pw ? Severity.Ok : Severity.Warning, IsOn = pw,
                    ActionText = pw ? "Turn off" : "Turn on"
                });

                Networks.Clear();
                foreach (var n in snap.Networks) Networks.Add(n);
                Rules.Clear();
                foreach (var r in snap.Rules) Rules.Add(r);
                FirewallSummary = snap.FirewallProfiles.Count == 0
                    ? "Firewall status unavailable"
                    : "Windows Firewall: " + string.Join("   ", snap.FirewallProfiles.Select(p => $"{p.Name} {(p.Enabled ? "on" : "OFF")}")) +
                      "   (this page only changes individual rules; it never switches the firewall off)";
                State.StatusText = "Sharing settings loaded";
            });
        }
        finally
        {
            _loading = false;
        }
    }

    private async Task ToggleSettingAsync(object? parameter)
    {
        if (parameter is not SettingRow row || !row.CanToggle) return;
        bool enable = !row.IsOn;
        string profile = SelectedProfile;
        OperationResult res = OperationResult.Fail("Not run");
        string action;

        switch (row.Id)
        {
            case "nd":
            case "fps":
            {
                string label = row.Id == "nd" ? "Network discovery" : "File and printer sharing";
                action = $"{(enable ? "Enable" : "Disable")} {label} ({profile})";
                if (enable && profile == "Public")
                {
                    if (!Dialogs.ConfirmTyped("Open the Public profile?",
                            $"Turning on {label} for the PUBLIC profile exposes this PC on untrusted networks such as cafes, airports and hotels.\n\n" +
                            "Prefer changing a trusted network to Private instead.", "ALLOW PUBLIC")) return;
                }
                else if (!Dialogs.Confirm(action + "?", $"{action}?\n\nOnly the related firewall rules change; Windows Firewall stays on. Rules that span several profiles change for all of them.", false)) return;
                bool ran = await RunBusyAsync(action + "...", async () =>
                    res = row.Id == "nd" ? await _adv.SetNetworkDiscoveryAsync(profile, enable) : await _adv.SetFilePrinterSharingAsync(profile, enable));
                if (ran) Report(res, action);
                break;
            }
            case "public":
            {
                action = enable ? "Enable Public folder sharing" : "Disable Public folder sharing";
                string msg = enable
                    ? "Share C:\\Users\\Public as 'Public' with READ access for Everyone?\n\nAnyone who can reach this PC and authenticate may read those files."
                    : "Remove the 'Public' share? The folder itself is not deleted.";
                if (!Dialogs.Confirm(action + "?", msg)) return;
                bool ran = await RunBusyAsync(action + "...", async () => res = await _adv.SetPublicFolderSharingAsync(enable, ShareAccessRight.Read));
                if (ran) Report(res, action);
                break;
            }
            case "pwd":
            {
                action = enable ? "Turn on password protected sharing" : "Turn off password protected sharing";
                if (!enable)
                {
                    if (!Dialogs.ConfirmTyped("Turn off password protection?",
                            "Without password protected sharing, accounts with BLANK passwords can sign in over the network, which is a serious security weakness.\n\nOnly do this on an isolated, trusted network.",
                            "TURN OFF")) return;
                }
                else if (!Dialogs.Confirm(action + "?", action + "?", false)) return;
                bool ran = await RunBusyAsync(action + "...", async () => res = await _adv.SetPasswordProtectedSharingAsync(enable));
                if (ran) Report(res, action);
                break;
            }
            default:
                return;
        }
        await RefreshAsync();
    }

    private async Task SetCategoryAsync(object? parameter, string category)
    {
        if (parameter is not NetworkProfileInfo n) return;
        if (n.Category == "DomainAuthenticated")
        {
            Dialogs.ShowInfo("Domain network", "Domain-authenticated networks are classified by the domain controller and cannot be changed here.");
            return;
        }
        if (n.Category == category) return;
        string msg = category == "Private"
            ? $"Mark '{n.Name}' ({n.InterfaceAlias}) as PRIVATE? Windows then allows discovery and file sharing according to your Private-profile rules. Only do this on a network you trust."
            : $"Mark '{n.Name}' ({n.InterfaceAlias}) as PUBLIC? File sharing and discovery will be blocked by the Public-profile rules.";
        if (!Dialogs.Confirm("Change network profile", msg, category == "Private")) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Changing network profile...", async () => res = await _adv.SetNetworkCategoryAsync(n.InterfaceIndex, category));
        if (ran) Report(res, "Change network profile");
        await RefreshAsync();
    }

    private async Task ToggleRuleAsync(object? parameter)
    {
        if (parameter is not FirewallRuleInfo r) return;
        bool enable = !r.Enabled;
        bool broad = enable && ((r.ProfileMask & 4) != 0 || r.ProfileMask == 0);
        string msg = $"{(enable ? "Enable" : "Disable")} the firewall rule '{r.DisplayName}'?" +
                     (broad ? "\n\nThis rule also applies to the PUBLIC profile." : "");
        if (!Dialogs.Confirm("Change firewall rule", msg, broad)) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Changing firewall rule...", async () => res = await _adv.SetFirewallRuleEnabledAsync(r.Name, enable));
        if (ran) Report(res, "Change firewall rule");
        await RefreshAsync();
    }
}
