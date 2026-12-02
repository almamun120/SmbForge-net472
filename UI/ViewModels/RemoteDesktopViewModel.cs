using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class RemoteDesktopViewModel : ViewModelBase
{
    private readonly IRemoteDesktopService _rdp;
    private string _selectedProfile = "Private";
    private string _notice = "";
    private bool _loading;
    private PrincipalInfo? _selectedUser;
    private RemoteDesktopState? _state;

    public RemoteDesktopViewModel(IRemoteDesktopService rdp, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _rdp = rdp;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ToggleSettingCommand = new AsyncCommand(ToggleSettingAsync);
        AddUserCommand = new AsyncCommand(AddUserAsync, () => _state?.Supported == true);
        RemoveUserCommand = new AsyncCommand(RemoveUserAsync, () => SelectedUser != null);
    }

    public override string Title => "Remote Desktop";
    public IReadOnlyList<string> Profiles { get; } = new[] { "Private", "Domain", "Public" };
    public ObservableCollection<SettingRow> Settings { get; } = new();
    public ObservableCollection<InfoRow> Details { get; } = new();
    public ObservableCollection<PrincipalInfo> Users { get; } = new();
    public PrincipalInfo? SelectedUser { get => _selectedUser; set => Set(ref _selectedUser, value); }
    public string Notice { get => _notice; private set => Set(ref _notice, value); }

    public string SelectedProfile
    {
        get => _selectedProfile;
        set { if (Set(ref _selectedProfile, value) && !_loading) _ = RefreshAsync(); }
    }

    public ICommand RefreshCommand { get; }
    public ICommand ToggleSettingCommand { get; }
    public ICommand AddUserCommand { get; }
    public ICommand RemoveUserCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        _loading = true;
        try
        {
            await RunBusyAsync("Reading Remote Desktop settings...", async () =>
            {
                var st = await _rdp.GetStateAsync(SelectedProfile);
                _state = st;
                Notice = st.UnsupportedReason ?? "";

                Settings.Clear();
                Settings.Add(new SettingRow
                {
                    Id = "rdp", Title = $"Remote Desktop ({st.Profile} profile)",
                    Description = "Lets permitted users connect to this PC with a Remote Desktop client (mstsc). Combines the Windows setting, the Remote Desktop service and the 'Remote Desktop' firewall rules.",
                    StateText = st.Enabled ? "On" : "Off", Level = st.Enabled ? Severity.Warning : Severity.Ok, IsOn = st.Enabled,
                    CanToggle = st.Supported, ActionText = st.Enabled ? "Turn off" : "Turn on"
                });
                Settings.Add(new SettingRow
                {
                    Id = "nla", Title = "Network Level Authentication (NLA)",
                    Description = "Users must authenticate before a session is created. Keep this on; turning it off exposes the login screen to anonymous attackers.",
                    StateText = st.NlaRequired ? "Required (recommended)" : "NOT required", Level = st.NlaRequired ? Severity.Ok : Severity.Error,
                    IsOn = st.NlaRequired, CanToggle = st.Supported, ActionText = st.NlaRequired ? "Turn off" : "Turn on"
                });

                Details.Clear();
                Details.Add(new InfoRow("Listening port", "TCP " + st.Port + (st.Port == 3389 ? " (default)" : "")));
                Details.Add(new InfoRow("Remote Desktop Services", st.ServiceText));
                Details.Add(new InfoRow($"Firewall rules ({st.Profile})",
                    st.Firewall == ToggleState.Unknown ? "No matching rules" : $"{st.FirewallEnabled} of {st.FirewallTotal} enabled",
                    st.Firewall == ToggleState.Enabled ? Severity.Warning : Severity.Ok));
                Details.Add(new InfoRow("Who can connect", "Administrators and members of 'Remote Desktop Users' (below)"));

                Users.Clear();
                foreach (var u in st.Users) Users.Add(u);
                State.StatusText = "Remote Desktop settings loaded";
            });
        }
        finally { _loading = false; }
    }

    private async Task ToggleSettingAsync(object? parameter)
    {
        if (parameter is not SettingRow row || !row.CanToggle || _state == null) return;
        bool enable = !row.IsOn;
        string profile = SelectedProfile;
        OperationResult res = OperationResult.Fail("Not run");
        string action;

        if (row.Id == "rdp")
        {
            action = enable ? $"Enable Remote Desktop ({profile})" : "Disable Remote Desktop";
            if (enable)
            {
                if (profile == "Public")
                {
                    if (!Dialogs.ConfirmTyped("Open Remote Desktop on Public networks?",
                            "Allowing Remote Desktop on the PUBLIC profile exposes the login screen on untrusted networks (cafes, hotels, airports). Prefer Private or a VPN.", "ALLOW PUBLIC")) return;
                }
                else if (!Dialogs.Confirm("Enable Remote Desktop?",
                             $"Anyone in Administrators or Remote Desktop Users with a password can sign in remotely.\n\nOnly TCP {_state.Port} on the {profile} profile is opened. Never forward this port from your router to the internet; use a VPN instead.\n\nContinue?")) return;
                if (!_state.NlaRequired && !Dialogs.Confirm("NLA is off", "Network Level Authentication is currently NOT required. Enabling Remote Desktop this way is risky. Continue anyway?")) return;
            }
            else if (!Dialogs.Confirm("Disable Remote Desktop?", "New Remote Desktop connections will be refused and the firewall rules are closed. Active sessions stay connected.", false)) return;

            bool ran = await RunBusyAsync(action + "...", async () => res = await _rdp.SetEnabledAsync(enable, profile));
            if (ran) Report(res, action);
        }
        else if (row.Id == "nla")
        {
            action = enable ? "Require Network Level Authentication" : "Turn off Network Level Authentication";
            if (!enable && !Dialogs.ConfirmTyped("Turn off NLA?",
                    "Without NLA, anyone who can reach the port sees the Windows login screen and can try passwords or exploit pre-authentication bugs. Older RDP clients may need it off; consider updating them instead.",
                    "TURN OFF NLA")) return;
            bool ran = await RunBusyAsync(action + "...", async () => res = await _rdp.SetNlaAsync(enable));
            if (ran) Report(res, action);
        }
        await RefreshAsync();
    }

    private async Task AddUserAsync()
    {
        string? account = Dialogs.PromptText("Allow Remote Desktop access", "Account to allow (local user or DOMAIN\\name):");
        if (account == null) return;
        if (!Dialogs.Confirm("Allow remote sign-in?", $"Add '{account}' to Remote Desktop Users? This account will be able to sign in to this PC remotely.")) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Adding user...", async () => res = await _rdp.AddUserAsync(account));
        if (ran) Report(res, "Add Remote Desktop user");
        await RefreshAsync();
    }

    private async Task RemoveUserAsync()
    {
        var u = SelectedUser;
        if (u == null) return;
        if (!Dialogs.Confirm("Remove access?", $"Remove '{u.Name}' from Remote Desktop Users?")) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Removing user...", async () => res = await _rdp.RemoveUserAsync(u.Name));
        if (ran) Report(res, "Remove Remote Desktop user");
        await RefreshAsync();
    }
}
