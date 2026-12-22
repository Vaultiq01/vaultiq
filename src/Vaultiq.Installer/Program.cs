using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Vaultiq.Installer;

internal static class Program
{
    private const string UninstallRegistrySubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Vaultiq";

    [STAThread]
    private static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        bool silent = args.Any(a =>
            a.Equals("--silent", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/silent", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/S", StringComparison.Ordinal));

        bool uninstall = args.Any(a =>
            a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase) ||
            a.Equals("/uninstall", StringComparison.OrdinalIgnoreCase));

        if (uninstall)
        {
            return RunUninstall(silent);
        }

        if (silent)
        {
            string? customDir = args
                .FirstOrDefault(a => a.StartsWith("--dir=", StringComparison.OrdinalIgnoreCase))
                ?.Substring("--dir=".Length)
                .Trim('"');

            string targetDir = string.IsNullOrWhiteSpace(customDir)
                ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Vaultiq")
                : customDir;

            try
            {
                PerformInstall(targetDir, createStartMenu: true, createDesktop: false);
                return 0;
            }
            catch
            {
                return 1;
            }
        }

        Application.Run(new InstallerForm());
        return 0;
    }

    private static int RunUninstall(bool silent)
    {
        bool isSwedish = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("sv", StringComparison.OrdinalIgnoreCase);
        string title = isSwedish ? "Avinstallera Vaultiq" : "Uninstall Vaultiq";
        string prompt = isSwedish
            ? "Vill du avinstallera Vaultiq från datorn?\n\n(Ditt krypterade lösenordsvalv i AppData tas INTE bort automatiskt.)"
            : "Do you want to uninstall Vaultiq from this computer?\n\n(Your encrypted password vault in AppData will NOT be deleted.)";

        if (!silent && MessageBox.Show(prompt, title, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
        {
            return 0;
        }

        try
        {
            string? installDir;
            using (RegistryKey? key = Registry.CurrentUser.OpenSubKey(UninstallRegistrySubKey))
            {
                installDir = key?.GetValue("InstallLocation") as string;
            }

            if (string.IsNullOrWhiteSpace(installDir))
            {
                installDir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
            }

            foreach (Process proc in Process.GetProcessesByName("Vaultiq"))
            {
                try { proc.Kill(); proc.WaitForExit(3000); } catch { }
            }

            string desktopLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Vaultiq.lnk");
            string startMenuLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Vaultiq.lnk");

            if (File.Exists(desktopLink)) File.Delete(desktopLink);
            if (File.Exists(startMenuLink)) File.Delete(startMenuLink);

            Registry.CurrentUser.DeleteSubKeyTree(UninstallRegistrySubKey, throwOnMissingSubKey: false);

            if (!string.IsNullOrWhiteSpace(installDir) && Directory.Exists(installDir))
            {
                string cmdArgs = $"/c ping 127.0.0.1 -n 3 > nul & rmdir /s /q \"{installDir}\"";
                Process.Start(new ProcessStartInfo("cmd.exe", cmdArgs)
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }

            if (!silent)
            {
                string doneMsg = isSwedish ? "Vaultiq har avinstallerats." : "Vaultiq has been uninstalled.";
                MessageBox.Show(doneMsg, title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            return 0;
        }
        catch (Exception ex)
        {
            if (!silent)
            {
                MessageBox.Show(ex.Message, title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            return 1;
        }
    }

    internal static void PerformInstall(string targetDir, bool createStartMenu, bool createDesktop)
    {
        foreach (Process proc in Process.GetProcessesByName("Vaultiq"))
        {
            try
            {
                proc.Kill();
                proc.WaitForExit(3000);
            }
            catch
            {
                // Ignore processes that already exited.
            }
        }

        Directory.CreateDirectory(targetDir);

        Assembly asm = Assembly.GetExecutingAssembly();
        using Stream payloadStream = asm.GetManifestResourceStream("VaultiqPayload.zip")
            ?? throw new InvalidOperationException("Embedded installer payload 'VaultiqPayload.zip' was not found.");

        using var archive = new ZipArchive(payloadStream, ZipArchiveMode.Read);
        archive.ExtractToDirectory(targetDir, overwriteFiles: true);

        string exePath = Path.Combine(targetDir, "Vaultiq.exe");
        string iconPath = Path.Combine(targetDir, "vaultiq.ico");
        string uninstallerPath = Path.Combine(targetDir, "Vaultiq-Uninstall.exe");

        string? selfExe = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(selfExe) && File.Exists(selfExe) &&
            !string.Equals(Path.GetFullPath(selfExe), Path.GetFullPath(uninstallerPath), StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(selfExe, uninstallerPath, overwrite: true);
        }

        if (createStartMenu)
        {
            string startMenuLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "Vaultiq.lnk");
            CreateShortcut(startMenuLink, exePath, targetDir, iconPath, "Vaultiq Password Manager");
        }

        if (createDesktop)
        {
            string desktopLink = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), "Vaultiq.lnk");
            CreateShortcut(desktopLink, exePath, targetDir, iconPath, "Vaultiq Password Manager");
        }

        using RegistryKey key = Registry.CurrentUser.CreateSubKey(UninstallRegistrySubKey);
        key.SetValue("DisplayName", "Vaultiq");
        key.SetValue("DisplayVersion", "1.1.0");
        key.SetValue("Publisher", "Vaultiq");
        key.SetValue("InstallLocation", targetDir);
        key.SetValue("DisplayIcon", File.Exists(iconPath) ? iconPath : exePath);
        key.SetValue("UninstallString", $"\"{uninstallerPath}\" --uninstall");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
    }

    private static void CreateShortcut(
        string shortcutPath,
        string targetPath,
        string workingDirectory,
        string iconPath,
        string description)
    {
        Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType is null) return;

        dynamic shell = Activator.CreateInstance(shellType)!;
        dynamic shortcut = shell.CreateShortcut(shortcutPath);
        shortcut.TargetPath = targetPath;
        shortcut.WorkingDirectory = workingDirectory;
        shortcut.Description = description;
        if (File.Exists(iconPath))
        {
            shortcut.IconLocation = iconPath;
        }
        shortcut.Save();
    }
}

internal sealed class InstallerForm : Form
{
    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, int wParam, int lParam);

    private const int WmNclButtonDown = 0xA1;
    private const int HtCaption = 0x2;

    private readonly Label _titleBarText;
    private readonly Label _subtitleLabel;
    private readonly Button _langButton;
    private readonly Label _folderLabel;
    private readonly TextBox _pathBox;
    private readonly Button _browseButton;
    private readonly CheckBox _startMenuCheck;
    private readonly CheckBox _desktopCheck;
    private readonly CheckBox _launchCheck;
    private readonly ProgressBar _progressBar;
    private readonly Label _statusLabel;
    private readonly Button _cancelButton;
    private readonly Button _installButton;

    private bool _isEnglish;

    public InstallerForm()
    {
        _isEnglish = !CultureInfo.CurrentUICulture.TwoLetterISOLanguageName.Equals("sv", StringComparison.OrdinalIgnoreCase);

        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(520, 480);
        BackColor = Color.FromArgb(7, 10, 18);
        ForeColor = Color.FromArgb(248, 250, 252);
        Font = new Font("Segoe UI", 9.5f);

        try
        {
            Icon = Icon.ExtractAssociatedIcon(Environment.ProcessPath ?? string.Empty);
        }
        catch { }

        // Outer crisp 1px border around borderless window
        Paint += (_, e) =>
        {
            using var pen = new Pen(Color.FromArgb(35, 47, 77), 1);
            e.Graphics.DrawRectangle(pen, 0, 0, ClientSize.Width - 1, ClientSize.Height - 1);
        };

        // Custom integrated Obsidian titlebar
        var titleBar = new Panel
        {
            Location = new Point(1, 1),
            Size = new Size(518, 38),
            BackColor = Color.FromArgb(11, 16, 30)
        };
        titleBar.MouseDown += DragWindow;

        var miniLogo = new PictureBox
        {
            Location = new Point(14, 9),
            Size = new Size(20, 20),
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.Transparent
        };
        miniLogo.MouseDown += DragWindow;

        _titleBarText = new Label
        {
            Location = new Point(42, 10),
            AutoSize = true,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(203, 213, 225)
        };
        _titleBarText.MouseDown += DragWindow;

        var minBtn = new Button
        {
            Text = "—",
            Location = new Point(430, 1),
            Size = new Size(44, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(11, 16, 30),
            ForeColor = Color.FromArgb(203, 213, 225),
            Font = new Font("Segoe UI", 9f)
        };
        minBtn.FlatAppearance.BorderSize = 0;
        minBtn.FlatAppearance.MouseOverBackColor = Color.FromArgb(23, 32, 54);
        minBtn.Click += (_, _) => WindowState = FormWindowState.Minimized;

        var closeBtn = new Button
        {
            Text = "✕",
            Location = new Point(474, 1),
            Size = new Size(44, 36),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(11, 16, 30),
            ForeColor = Color.FromArgb(203, 213, 225),
            Font = new Font("Segoe UI", 9.5f)
        };
        closeBtn.FlatAppearance.BorderSize = 0;
        closeBtn.FlatAppearance.MouseOverBackColor = Color.FromArgb(244, 63, 94);
        closeBtn.Click += (_, _) => Close();

        titleBar.Controls.AddRange([miniLogo, _titleBarText, minBtn, closeBtn]);

        var logoBox = new PictureBox
        {
            Location = new Point(28, 56),
            Size = new Size(52, 52),
            SizeMode = PictureBoxSizeMode.Zoom,
            BackColor = Color.Transparent
        };
        using (Stream? logoStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("VaultiqLogo.png"))
        {
            if (logoStream is not null)
            {
                Image img = Image.FromStream(logoStream);
                logoBox.Image = img;
                miniLogo.Image = img;
            }
        }

        var titleLabel = new Label
        {
            Text = "Vaultiq",
            Location = new Point(92, 54),
            AutoSize = true,
            Font = new Font("Segoe UI", 18f, FontStyle.Bold),
            ForeColor = Color.FromArgb(248, 250, 252)
        };

        _subtitleLabel = new Label
        {
            Location = new Point(94, 88),
            AutoSize = true,
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(34, 211, 238)
        };

        _langButton = new Button
        {
            Location = new Point(416, 60),
            Size = new Size(76, 30),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(16, 22, 38),
            ForeColor = Color.FromArgb(203, 213, 225)
        };
        _langButton.FlatAppearance.BorderColor = Color.FromArgb(35, 47, 77);
        _langButton.Click += (_, _) => { _isEnglish = !_isEnglish; ApplyLocalization(); };

        var card = new Panel
        {
            Location = new Point(28, 126),
            Size = new Size(464, 274),
            BackColor = Color.FromArgb(16, 22, 38)
        };
        card.Paint += (_, e) =>
        {
            using var pen = new Pen(Color.FromArgb(35, 47, 77), 1);
            e.Graphics.DrawRectangle(pen, 0, 0, card.Width - 1, card.Height - 1);
        };

        _folderLabel = new Label
        {
            Location = new Point(20, 18),
            AutoSize = true,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(203, 213, 225)
        };

        _pathBox = new TextBox
        {
            Location = new Point(20, 42),
            Size = new Size(330, 28),
            BackColor = Color.FromArgb(23, 32, 54),
            ForeColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Text = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs",
                "Vaultiq")
        };

        _browseButton = new Button
        {
            Location = new Point(358, 40),
            Size = new Size(86, 30),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(23, 32, 54),
            ForeColor = Color.FromArgb(248, 250, 252)
        };
        _browseButton.FlatAppearance.BorderColor = Color.FromArgb(51, 68, 112);
        _browseButton.Click += OnBrowseClicked;

        _startMenuCheck = new CheckBox
        {
            Location = new Point(20, 88),
            Size = new Size(420, 24),
            Checked = true,
            ForeColor = Color.FromArgb(248, 250, 252)
        };

        _desktopCheck = new CheckBox
        {
            Location = new Point(20, 120),
            Size = new Size(420, 24),
            Checked = true,
            ForeColor = Color.FromArgb(248, 250, 252)
        };

        _launchCheck = new CheckBox
        {
            Location = new Point(20, 152),
            Size = new Size(420, 24),
            Checked = true,
            ForeColor = Color.FromArgb(248, 250, 252)
        };

        _progressBar = new ProgressBar
        {
            Location = new Point(20, 194),
            Size = new Size(424, 14),
            Style = ProgressBarStyle.Marquee,
            Visible = false
        };

        _statusLabel = new Label
        {
            Location = new Point(20, 218),
            Size = new Size(424, 42),
            ForeColor = Color.FromArgb(148, 163, 184)
        };

        card.Controls.AddRange([_folderLabel, _pathBox, _browseButton, _startMenuCheck, _desktopCheck, _launchCheck, _progressBar, _statusLabel]);

        _cancelButton = new Button
        {
            Location = new Point(236, 418),
            Size = new Size(100, 40),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(16, 22, 38),
            ForeColor = Color.FromArgb(203, 213, 225)
        };
        _cancelButton.FlatAppearance.BorderColor = Color.FromArgb(35, 47, 77);
        _cancelButton.Click += (_, _) => Close();

        _installButton = new Button
        {
            Location = new Point(346, 418),
            Size = new Size(146, 40),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(99, 102, 241),
            ForeColor = Color.White,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
        };
        _installButton.FlatAppearance.BorderSize = 0;
        _installButton.Click += OnInstallClicked;

        Controls.AddRange([titleBar, logoBox, titleLabel, _subtitleLabel, _langButton, card, _cancelButton, _installButton]);
        ApplyLocalization();
    }

    private void DragWindow(object? sender, MouseEventArgs e)
    {
        if (e.Button == MouseButtons.Left)
        {
            ReleaseCapture();
            _ = SendMessage(Handle, WmNclButtonDown, HtCaption, 0);
        }
    }

    private void ApplyLocalization()
    {
        Text = _isEnglish ? "Vaultiq Setup" : "Vaultiq Installation";
        _titleBarText.Text = Text;
        _langButton.Text = _isEnglish ? "EN / SV" : "SV / EN";
        _subtitleLabel.Text = _isEnglish
            ? "Zero-Knowledge Password Manager • v1.1"
            : "Lokalt krypterad lösenordshanterare • v1.1";
        _folderLabel.Text = _isEnglish ? "Installation folder" : "Installationsmapp";
        _browseButton.Text = _isEnglish ? "Browse..." : "Bläddra...";
        _startMenuCheck.Text = _isEnglish ? "Create Start Menu shortcut" : "Skapa genväg på Start-menyn";
        _desktopCheck.Text = _isEnglish ? "Create Desktop shortcut" : "Skapa genväg på Skrivbordet";
        _launchCheck.Text = _isEnglish ? "Launch Vaultiq after installation" : "Starta Vaultiq när installationen är klar";
        _cancelButton.Text = _isEnglish ? "Cancel" : "Avbryt";
        _installButton.Text = _isEnglish ? "Install Vaultiq" : "Installera Vaultiq";
    }

    private void OnBrowseClicked(object? sender, EventArgs e)
    {
        using var dlg = new FolderBrowserDialog
        {
            Description = _isEnglish ? "Select installation folder" : "Välj installationsmapp",
            SelectedPath = Directory.Exists(_pathBox.Text)
                ? _pathBox.Text
                : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            _pathBox.Text = dlg.SelectedPath;
        }
    }

    private async void OnInstallClicked(object? sender, EventArgs e)
    {
        string targetDir = _pathBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(targetDir))
        {
            _statusLabel.Text = _isEnglish ? "Please choose a valid folder." : "Välj en giltig mapp.";
            return;
        }

        _installButton.Enabled = false;
        _cancelButton.Enabled = false;
        _browseButton.Enabled = false;
        _progressBar.Visible = true;
        _statusLabel.Text = _isEnglish ? "Installing Vaultiq..." : "Installerar Vaultiq...";

        bool startMenu = _startMenuCheck.Checked;
        bool desktop = _desktopCheck.Checked;
        bool launch = _launchCheck.Checked;

        try
        {
            await Task.Run(() => Program.PerformInstall(targetDir, startMenu, desktop));
            _progressBar.Visible = false;
            _statusLabel.Text = _isEnglish ? "Installation complete!" : "Installationen är klar!";

            string exePath = Path.Combine(targetDir, "Vaultiq.exe");
            if (launch && File.Exists(exePath))
            {
                Process.Start(new ProcessStartInfo(exePath) { UseShellExecute = true });
            }

            Close();
        }
        catch (Exception ex)
        {
            _progressBar.Visible = false;
            _statusLabel.Text = (_isEnglish ? "Installation failed: " : "Installationen misslyckades: ") + ex.Message;
            _installButton.Enabled = true;
            _cancelButton.Enabled = true;
            _browseButton.Enabled = true;
        }
    }
}
