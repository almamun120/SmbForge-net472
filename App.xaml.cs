using System.Windows;
using SmbForge.UI;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;
using SmbForge.UI.ViewModels;

namespace SmbForge;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var log = new AppLogger();
        log.Info("App", "SmbForge starting");

        DispatcherUnhandledException += (_, a) =>
        {
            log.Error("App", "Unhandled UI exception", a.Exception);
            MessageBox.Show("An unexpected error occurred:\n\n" + a.Exception.Message + "\n\nDetails were written to the log.",
                "SmbForge", MessageBoxButton.OK, MessageBoxImage.Error);
            a.Handled = true;
        };
        AppDomain.CurrentDomain.UnhandledException += (_, a) => log.Error("App", "Fatal exception", a.ExceptionObject as Exception);
        TaskScheduler.UnobservedTaskException += (_, a) =>
        {
            log.Error("App", "Unobserved task exception", a.Exception);
            a.SetObserved();
        };

        if (!ElevationHelper.IsAdministrator())
        {
            log.Warn("App", "Started without administrator rights");
            var answer = MessageBox.Show(
                "SmbForge needs administrator rights to manage SMB, shares, firewall rules and services.\n\nRestart it elevated now?",
                "Administrator required", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (answer == MessageBoxResult.Yes) ElevationHelper.RelaunchElevated();
            Shutdown();
            return;
        }

        var os = WindowsInfo.Detect();
        log.Info("App", $"{os.Description}; edition={os.EditionId}; supported={os.IsSupported}");

        // ---- composition root (manual DI keeps the single-file EXE dependency-free)
        var reboot = new RebootTracker();
        IPowerShellRunner ps = new PowerShellRunner(log);
        IWindowsServiceManager services = new WindowsServiceManager(log);
        INetworkBindingService bindings = new NetworkBindingService(log);
        ISmbConfigService smb = new SmbConfigService(ps, log);
        IShareService shares = new ShareService(ps, log);
        IPermissionService perm = new PermissionService(ps, log);
        IAdvancedSharingService adv = new AdvancedSharingService(ps, services, log);
        IPrinterService printers = new PrinterService(ps, services, log);
        IRemoteDesktopService rdp = new RemoteDesktopService(ps, services, adv, log);
        IMediaFeatureService media = new MediaFeatureService(ps, services, log);
        IBackupService backup = new BackupService(smb, shares, perm, adv, services, bindings, log);
        IRepairService repair = new RepairService(ps, services, smb, adv, bindings, log);
        IDashboardService dashboard = new DashboardService(ps, services, reboot, log);

        var state = new UiState();
        IDialogService dialogs = new DialogService(shares);

        AsyncCommand.GlobalErrorHandler = ex =>
        {
            log.Error("Command", "Unhandled command error", ex);
            dialogs.ShowError("Unexpected error", ex.Message);
        };

        var main = new MainViewModel(state, log, reboot, os,
            new DashboardViewModel(dashboard, state, dialogs, log, reboot),
            new SmbViewModel(smb, state, dialogs, log, reboot),
            new SharesViewModel(shares, perm, state, dialogs, log, reboot),
            new PermissionsViewModel(shares, perm, state, dialogs, log, reboot),
            new AdvancedSharingViewModel(adv, state, dialogs, log, reboot),
            new PrintersViewModel(printers, state, dialogs, log, reboot),
            new RemoteDesktopViewModel(rdp, state, dialogs, log, reboot),
            new MediaFeaturesViewModel(media, state, dialogs, log, reboot),
            new RepairViewModel(repair, backup, state, dialogs, log, reboot),
            new BackupViewModel(backup, state, dialogs, log, reboot),
            new LogViewModel(state, dialogs, log, reboot));

        var window = new MainWindow { DataContext = main };
        window.Show();
    }
}
