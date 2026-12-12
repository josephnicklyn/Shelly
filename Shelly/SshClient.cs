using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace Shelly
{

    internal sealed class SshClinetWrapper : IDisposable
    {
        // POSIX-ish user name: letter/underscore first, max 32 chars, optional trailing $ (machine accounts)
        internal static readonly Regex UserNameRegex = new Regex(@"^[A-Za-z_][A-Za-z0-9._-]{0,31}\$?$", RegexOptions.CultureInvariant);

        private static readonly Regex AnsiRegex = new Regex(@"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-Za-z]|\x1b[=>]", RegexOptions.CultureInvariant);

        // Turns the switched shell into a quiet, line-based reader: no echo, no line editing, no prompts, no history.
        private const string QUIET_SHELL_SETUP =
            "stty -echo 2>/dev/null; set +o emacs +o vi 2>/dev/null; PS1=''; PS2=''; PS3=''; PS4=''; unset PROMPT_COMMAND HISTFILE 2>/dev/null; ";

        private static readonly TimeSpan PasswordPromptWait = TimeSpan.FromSeconds(3); // how long to wait for sudo to ask
        private static readonly TimeSpan ProbeWait = TimeSpan.FromSeconds(5);          // re-send the probe after this
        private const int MaxProbeAttempts = 6;
        private const int MaxPasswordPrompts = 3;

        private enum LoginMode
        {
            FixedPassword,        // password given to the constructor (old behaviour)
            KeyboardInteractive,  // ask when the server asks (banner is shown first)
            PromptedPassword      // server has no keyboard-interactive: ask, then use "password" auth
        }

        private readonly string _host;
        private readonly string _loginUser;
        private readonly string _fixedPassword;
        private readonly Func<string, string> _loginPasswordPrompt;
        private readonly Action<string> _bannerHandler;
        private LoginMode _loginMode;
        private ConnectionInfo _connectionInfo;
        private string _banner;
        private bool _bannerShown;
        private bool _serverPrompted;
        private SshClient _sshClient = null;
        private bool _disposed;

        private string _cwd;           // cwd of the current (effective) identity
        private string _loginCwd;      // login user's cwd, saved while switched

        private ShellStream _sudoShell; // live "sudo su - <user>" session while switched
        private string _switchedUser;

        public SshClinetWrapper(
            string host,
            string username,
            string password
        )
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentNullException("Host is required", nameof(host));
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentNullException("Username is required", nameof(username));
            if (string.IsNullOrWhiteSpace(password))
                throw new ArgumentNullException("Password is required", nameof(password));

            _host = host;
            _loginUser = username;
            _fixedPassword = password;
            _loginMode = LoginMode.FixedPassword;
        }

        /// <summary>
        /// Connects first and asks for the login password only when the server asks for it,
        /// so the server's pre-login banner (sshd "Banner") is shown before the password prompt.
        /// The password is treated as rotating: it is asked for on every new connection
        /// and never stored.
        /// </summary>
        /// <param name="passwordPrompt">Gets the prompt text, returns the password or null to cancel.</param>
        /// <param name="bannerHandler">Receives the server banner (once), before any password prompt.</param>
        public SshClinetWrapper(
            string host,
            string username,
            Func<string, string> passwordPrompt,
            Action<string> bannerHandler = null
        )
        {
            if (string.IsNullOrWhiteSpace(host))
                throw new ArgumentNullException("Host is required", nameof(host));
            if (string.IsNullOrWhiteSpace(username))
                throw new ArgumentNullException("Username is required", nameof(username));

            _host = host;
            _loginUser = username;
            _loginPasswordPrompt = passwordPrompt ?? throw new ArgumentNullException(nameof(passwordPrompt));
            _bannerHandler = bannerHandler;
            _loginMode = LoginMode.KeyboardInteractive;
        }

        /// <summary>Builds the connection info for a new SSH connection.</summary>
        private ConnectionInfo CreateConnectionInfo()
        {
            AuthenticationMethod auth;
            switch (_loginMode)
            {
                case LoginMode.FixedPassword:
                    auth = new PasswordAuthenticationMethod(_loginUser, _fixedPassword);
                    break;

                case LoginMode.PromptedPassword:
                    auth = new PasswordAuthenticationMethod(_loginUser, AskLoginPassword("password: "));
                    break;

                default:
                    var ki = new KeyboardInteractiveAuthenticationMethod(_loginUser);
                    ki.AuthenticationPrompt += (sender, e) =>
                    {
                        _serverPrompted = true;
                        if (!string.IsNullOrWhiteSpace(e.Instruction))
                            Console.WriteLine(e.Instruction);
                        foreach (var prompt in e.Prompts)
                        {
                            prompt.Response = prompt.IsEchoed
                                ? AskEchoed(prompt.Request)
                                : AskLoginPassword(prompt.Request);
                        }
                    };
                    auth = ki;
                    break;
            }

            var info = new ConnectionInfo(_host, _loginUser, auth);
            info.AuthenticationBanner += (sender, e) =>
            {
                _banner = e.BannerMessage;
                if (_bannerShown)
                    return; // only once, not again on every retry
                _bannerShown = true;
                _bannerHandler?.Invoke(e.BannerMessage);
            };
            return info;
        }

        private string AskLoginPassword(string serverPrompt)
        {
            var request = string.IsNullOrWhiteSpace(serverPrompt) ? "password: " : serverPrompt.TrimStart();
            var password = _loginPasswordPrompt(_loginUser + "@" + _host + " " + request);
            if (password == null)
                throw new OperationCanceledException("Login cancelled.");
            return password;
        }

        private static string AskEchoed(string request)
        {
            Console.Write(request);
            return Console.ReadLine() ?? "";
        }

        public bool IsConnected => (_sshClient?.IsConnected ?? false);

        /// <summary>True while commands are being run through "sudo su - &lt;user&gt;".</summary>
        public bool IsSwitched => _sudoShell != null;

        /// <summary>The user commands currently run as.</summary>
        public string EffectiveUser => IsSwitched ? _switchedUser : _loginUser;

        public string LoginUser => _loginUser;

        /// <summary>
        /// Called whenever sudo asks for a password. Receives the prompt text and returns the
        /// password, or null/empty to cancel. The value is sent to sudo once and never kept.
        /// </summary>
        public Func<string, string> PasswordPrompt { get; set; }

        public void ConnectSsh()
        {
            ThrowIfDisposed();

            if (_sshClient == null || !_sshClient.IsConnected)
            {
                _sshClient?.Dispose();
                _sshClient = null;

                _serverPrompted = false;
                _connectionInfo = CreateConnectionInfo();
                var client = new SshClient(_connectionInfo);
                try
                {
                    client.Connect();
                }
                catch (SshAuthenticationException) when (_loginMode == LoginMode.KeyboardInteractive && !_serverPrompted)
                {
                    // Server rejected keyboard-interactive without asking anything (it only allows
                    // "password"): the banner has been shown by now, so ask and use password auth.
                    client.Dispose();
                    _loginMode = LoginMode.PromptedPassword;
                    _connectionInfo = CreateConnectionInfo();
                    client = new SshClient(_connectionInfo);
                    try
                    {
                        client.Connect();
                    }
                    catch
                    {
                        client.Dispose(); // stays in password mode for the next attempt
                        throw;
                    }
                }
                catch
                {
                    client.Dispose();
                    throw;
                }
                _sshClient = client;
            }

            if (_cwd == null)
            {
                using (var command = _sshClient.CreateCommand("pwd"))
                {
                    command.Execute();
                    if (command.ExitStatus != 0 || string.IsNullOrWhiteSpace(command.Result))
                        throw new InvalidOperationException("Unable to determine the remote working directory: " + command.Error);

                    _cwd = command.Result.Trim();
                }
            }
        }

        /// <summary>
        /// Runs a command as the effective user in the tracked cwd, then updates the cwd.
        /// Returns stdout, plus stderr when the command failed (merged when switched).
        /// </summary>
        public async Task<string> RunCommandAsync(
            string command,
            CancellationToken cancellationToken = default
        )
        {
            ThrowIfDisposed();

            if (string.IsNullOrWhiteSpace(command))
                throw new ArgumentException("Command is required", nameof(command));

            cancellationToken.ThrowIfCancellationRequested();
            ConnectSsh();

            var result = await RunTrackedAsync(command, cancellationToken).ConfigureAwait(false);

            if (result.ExitStatus != 0 && !string.IsNullOrWhiteSpace(result.Error))
                return string.IsNullOrEmpty(result.Output) ? result.Error : result.Output + "\n" + result.Error;

            return result.Output;
        }

        public async Task ChangeDirectoryAsync(
            string remotePath,
            CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            if (string.IsNullOrWhiteSpace(remotePath))
                throw new ArgumentException("Remote path is required", nameof(remotePath));

            cancellationToken.ThrowIfCancellationRequested();
            ConnectSsh();

            var result = await RunTrackedAsync("cd " + QuoteShellArgument(remotePath), cancellationToken).ConfigureAwait(false);
            if (result.ExitStatus != 0)
                throw new InvalidOperationException("Unable to change remote working directory: " + result.Error + result.Output);
        }

        internal async Task<bool> RemotePathExistsAsync(string remotePath)
        {
            ThrowIfDisposed();
            ConnectSsh();
            string quoted = QuoteShellArgument(ResolveRemotePath(remotePath));
            var result = await RunTrackedAsync("[ -e " + quoted + " ] || [ -L " + quoted + " ]", CancellationToken.None).ConfigureAwait(false);
            return result.ExitStatus == 0;
        }

        internal sealed class PathCompletion
        {
            public string Name;
            public bool IsDirectory;
        }

        internal async Task<List<PathCompletion>> CompleteRemotePathAsync(string directory, string prefix)
        {
            ThrowIfDisposed();
            ConnectSsh();
            string remoteDirectory = ResolveRemotePath(string.IsNullOrEmpty(directory) ? "." : directory);
            string searchPrefix = remoteDirectory.TrimEnd('/') + "/" + prefix;
            string script =
                "if [ ! -d " + QuoteShellArgument(remoteDirectory) + " ] || [ ! -r " + QuoteShellArgument(remoteDirectory) +
                " ] || [ ! -x " + QuoteShellArgument(remoteDirectory) + " ]; then " +
                "printf '%s\\n' 'Cannot access completion directory.' >&2; exit 1; fi\n" +
                "for __ssh01_path in " + QuoteShellArgument(searchPrefix) + "*; do\n" +
                "  [ -e \"$__ssh01_path\" ] || [ -L \"$__ssh01_path\" ] || continue\n" +
                "  if [ -d \"$__ssh01_path\" ]; then printf D; else printf F; fi\n" +
                "  printf '%s' \"$__ssh01_path\" | base64 | tr -d '\\n'\n" +
                "  printf '\\n'\n" +
                "done";

            var result = await RunTrackedAsync(script, CancellationToken.None).ConfigureAwait(false);
            if (result.ExitStatus != 0)
                throw new InvalidOperationException("Remote completion failed: " + (result.Error + result.Output).Trim());

            var matches = new List<PathCompletion>();
            string parent = remoteDirectory.TrimEnd('/') + "/";
            var utf8 = new UTF8Encoding(false, true);
            foreach (string line in result.Output.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string record = line.TrimEnd('\r');
                if (record.Length < 2 || (record[0] != 'D' && record[0] != 'F'))
                    throw new InvalidOperationException("Invalid remote completion response.");
                string path = utf8.GetString(Convert.FromBase64String(record.Substring(1)));
                if (!path.StartsWith(parent, StringComparison.Ordinal))
                    throw new InvalidOperationException("Invalid remote completion path.");
                string name = path.Substring(parent.Length);
                if (name.Any(char.IsControl))
                    throw new InvalidOperationException("Cannot complete filenames containing control characters.");
                matches.Add(new PathCompletion { Name = name, IsDirectory = record[0] == 'D' });
            }
            return matches;
        }

        // ------------------------------------------------------------------
        // sudo su - <user>
        // ------------------------------------------------------------------

        /// <summary>
        /// Switches subsequent commands and file transfers to <paramref name="targetUser"/>
        /// via "sudo su - &lt;user&gt;", asking for the sudo password through
        /// <see cref="PasswordPrompt"/> every time. Always switches from the login user
        /// (no nesting); switching to the login user itself just reverts.
        /// </summary>
        public async Task SwitchUserAsync(string targetUser, CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();

            if (string.IsNullOrWhiteSpace(targetUser) || !UserNameRegex.IsMatch(targetUser))
                throw new ArgumentException("Invalid user name '" + targetUser + "'.", nameof(targetUser));

            ConnectSsh();

            if (string.Equals(targetUser, _loginUser, StringComparison.Ordinal))
            {
                RevertToLoginUser();
                return;
            }

            if (PasswordPrompt == null)
                throw new InvalidOperationException("No password prompt is configured for sudo.");

            var modes = new Dictionary<TerminalModes, uint> { { TerminalModes.ECHO, 0 } };
            var shell = _sshClient.CreateShellStream("dumb", 250, 50, 0, 0, 64 * 1024, modes);
            string home;
            try
            {
                home = await Task.Run(() => EstablishSudoShell(shell, targetUser, cancellationToken), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                shell.Dispose();
                throw;
            }

            // Success: replace any previous switched session.
            if (!IsSwitched)
                _loginCwd = _cwd;
            CloseSudoShell();

            _sudoShell = shell;
            _switchedUser = targetUser;
            _cwd = home; // "su -" starts in the target's home
        }

        internal async Task<IDisposable> BeginTemporaryUserAsync(string targetUser, CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            if (string.IsNullOrWhiteSpace(targetUser) || !UserNameRegex.IsMatch(targetUser))
                throw new ArgumentException("Invalid user name '" + targetUser + "'.", nameof(targetUser));

            ConnectSsh();
            if (string.Equals(targetUser, EffectiveUser, StringComparison.Ordinal))
                return null;

            ShellStream shell = null;
            string cwd = _loginCwd ?? _cwd;
            if (!string.Equals(targetUser, _loginUser, StringComparison.Ordinal))
            {
                if (PasswordPrompt == null)
                    throw new InvalidOperationException("No password prompt is configured for sudo.");

                var modes = new Dictionary<TerminalModes, uint> { { TerminalModes.ECHO, 0 } };
                shell = _sshClient.CreateShellStream("dumb", 250, 50, 0, 0, 64 * 1024, modes);
                try
                {
                    cwd = await Task.Run(() => EstablishSudoShell(shell, targetUser, cancellationToken), cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    shell.Dispose();
                    throw;
                }
            }

            var scope = new TemporaryUserScope(this);
            _sudoShell = shell;
            _switchedUser = shell == null ? null : targetUser;
            _cwd = cwd;
            return scope;
        }

        private sealed class TemporaryUserScope : IDisposable
        {
            private readonly SshClinetWrapper _owner;
            private readonly ShellStream _previousShell;
            private readonly string _previousUser;
            private readonly string _previousCwd;
            private readonly string _previousLoginCwd;
            private bool _disposed;

            public TemporaryUserScope(SshClinetWrapper owner)
            {
                _owner = owner;
                _previousShell = owner._sudoShell;
                _previousUser = owner._switchedUser;
                _previousCwd = owner._cwd;
                _previousLoginCwd = owner._loginCwd;
            }

            public void Dispose()
            {
                if (_disposed)
                    return;
                _disposed = true;
                try
                {
                    if (_owner._sudoShell != _previousShell)
                        _owner.CloseSudoShell();
                }
                finally
                {
                    _owner._sudoShell = _previousShell;
                    _owner._switchedUser = _previousUser;
                    _owner._cwd = _previousCwd;
                    _owner._loginCwd = _previousLoginCwd;
                }
            }
        }

        /// <summary>Leaves the switched session and restores the login user's cwd.</summary>
        public void RevertToLoginUser()
        {
            if (!IsSwitched)
                return;

            CloseSudoShell();
            _switchedUser = null;
            _cwd = _loginCwd ?? _cwd;
            _loginCwd = null;
        }

        private string EstablishSudoShell(ShellStream shell, string targetUser, CancellationToken cancellationToken)
        {
            var id = Guid.NewGuid().ToString("N");

            // Markers are split in the shell source ('a''b') so an echoed command line never matches.
            var pwMarker = "__SSH01PW" + id + "__";
            var pwShell = "'__SSH01PW''" + id + "__'";
            var probeMarker = "__SSH01_" + id + "__:";
            var probe = QUIET_SHELL_SETUP +
                        "printf '\\n%s%s:%s:%s\\n' '__SSH01_' '" + id + "__' \"$(id -un)\" \"$(pwd)\"";

            var expect = new Regex(
                "(?<pw>" + Regex.Escape(pwMarker) + @"|\[sudo\][^\r\n]*:\s*$)" +
                "|(?<ok>" + Regex.Escape(probeMarker) + @"(?<user>[^:\r\n]*):(?<home>[^\r\n]*)\r?\n)",
                RegexOptions.CultureInvariant);

            // After a password is sent: the first non-blank output means sudo finished authenticating
            // (shell prompt/banner, or "Sorry, try again" followed by a new prompt).
            var afterPassword = new Regex(expect + @"|\S", RegexOptions.CultureInvariant);

            var transcript = new StringBuilder();

            // Quiet the login shell, then run exactly "sudo su - <user>" (-k: never use cached credentials).
            shell.WriteLine(QUIET_SHELL_SETUP);
            shell.WriteLine("SUDO_PROMPT=" + pwShell + " sudo -k su - " + QuoteShellArgument(targetUser));

            int prompts = 0;
            int probes = 0;
            bool awaitingAuth = false;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string text;
                if (awaitingAuth)
                {
                    // Don't type ahead while sudo may still be reading a password: wait for its verdict.
                    var first = shell.Expect(afterPassword, TimeSpan.FromSeconds(60), -1);
                    if (first == null)
                    {
                        if (shell.CanRead)
                            shell.Write("\x03");
                        throw new InvalidOperationException("sudo su - " + targetUser + " did not respond. " + SudoErrorText(transcript));
                    }
                    transcript.Append(first);
                    text = expect.IsMatch(first)
                        ? first
                        : shell.Expect(expect, TimeSpan.FromMilliseconds(500), -1); // e.g. "Sorry, try again" + prompt
                    awaitingAuth = false;

                    if (text == null)
                    {
                        // Authenticated (or sudo gave up): find out which shell we are in.
                        shell.WriteLine(probe);
                        probes = 1;
                        continue;
                    }
                }
                else
                {
                    text = shell.Expect(expect, probes == 0 ? PasswordPromptWait : ProbeWait, -1);
                }

                if (text == null)
                {
                    if (!shell.CanRead)
                        throw new InvalidOperationException("sudo su - " + targetUser + " failed: session closed. " + SudoErrorText(transcript));

                    // Nothing asked for a password (NOPASSWD) or the probe was swallowed: (re)send it.
                    if (probes >= MaxProbeAttempts)
                    {
                        shell.Write("\x03");
                        throw new InvalidOperationException("sudo su - " + targetUser + " timed out. " + SudoErrorText(transcript));
                    }
                    shell.WriteLine(probe);
                    probes++;
                    continue;
                }

                transcript.Append(text);
                var m = expect.Match(text);

                if (m.Groups["pw"].Success)
                {
                    prompts++;
                    if (prompts > MaxPasswordPrompts)
                    {
                        shell.Write("\x03");
                        throw new InvalidOperationException("sudo su - " + targetUser + " failed: too many password attempts.");
                    }

                    var promptText = (prompts == 1 ? "" : "Sorry, try again.\n") + "[sudo] password for " + _loginUser + ": ";
                    var password = PasswordPrompt(promptText);
                    if (string.IsNullOrEmpty(password))
                    {
                        shell.Write("\x03");
                        throw new InvalidOperationException("sudo su - " + targetUser + " cancelled.");
                    }

                    shell.Write(password + "\n");
                    password = null; // not kept anywhere
                    awaitingAuth = true;
                    continue;
                }

                // Probe answered: are we really the target user?
                var gotUser = m.Groups["user"].Value.Trim();
                var home = m.Groups["home"].Value.Trim();
                if (gotUser != targetUser || string.IsNullOrWhiteSpace(home))
                    throw new InvalidOperationException("sudo su - " + targetUser + " failed. " + SudoErrorText(transcript));

                // Drain anything left from re-sent probes so the next command starts clean.
                SyncShell(shell);
                return home;
            }
        }

        private static string SudoErrorText(StringBuilder transcript)
        {
            var lines = CleanTerminalText(transcript.ToString())
                .Split('\n')
                .Select(l => l.Trim())
                .Where(l => l.Length > 0 && l.IndexOf("__SSH01", StringComparison.Ordinal) < 0)
                .Where(l => Regex.IsMatch(l, @"sudo|Sorry|su:|incorrect|not allowed|denied|failure|authentication", RegexOptions.IgnoreCase))
                .ToArray();
            return lines.Length == 0 ? "" : string.Join(" ", lines);
        }

        private static void SyncShell(ShellStream shell)
        {
            var id = Guid.NewGuid().ToString("N");
            shell.WriteLine("printf '\\n%s%s\\n' '__SSH01_SYNC' '" + id + "__'");
            var text = shell.Expect(new Regex(Regex.Escape("__SSH01_SYNC" + id + "__") + @"\r?\n"), TimeSpan.FromSeconds(30), -1);
            if (text == null)
                throw new InvalidOperationException("Switched session is not responding.");
        }

        private void CloseSudoShell()
        {
            if (_sudoShell == null)
                return;
            try
            {
                if (_sudoShell.CanWrite)
                    _sudoShell.WriteLine("exit");
            }
            catch { /* closing anyway */ }
            _sudoShell.Dispose();
            _sudoShell = null;

        }

        // ------------------------------------------------------------------
        // File transfer
        // ------------------------------------------------------------------

        public async Task UploadFileAsync(
            string localPath,
            string remotePath,
            CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            ConnectSsh();
            remotePath = ResolveRemotePath(remotePath);

            var eof = "__SSH01_EOF" + Guid.NewGuid().ToString("N") + "__";
            var payload = Convert.ToBase64String(File.ReadAllBytes(localPath), Base64FormattingOptions.InsertLineBreaks).Replace("\r", "");
            var upload = "base64 -d > " + QuoteShellArgument(remotePath) + " <<'" + eof + "'\n" + payload + "\n" + eof;
            var result = await RunTrackedAsync(upload, cancellationToken).ConfigureAwait(false);
            if (result.ExitStatus != 0)
                throw new InvalidOperationException("Upload as " + EffectiveUser + " failed: " + (result.Error + result.Output).Trim());
        }

        public async Task DownloadFileAsync(
            string localPath,
            string remotePath,
            CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            ConnectSsh();
            remotePath = ResolveRemotePath(remotePath);
            var destination = Path.GetFullPath(localPath);
            var temporaryPath = Path.Combine(Path.GetDirectoryName(destination), ".ssh01-" + Guid.NewGuid().ToString("N") + ".tmp");

            bool temporaryCreated = false;
            try
            {
                using (var fileStream = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write))
                {
                    temporaryCreated = true;
                    var result = await RunTrackedAsync("base64 < " + QuoteShellArgument(remotePath), cancellationToken).ConfigureAwait(false);
                    if (result.ExitStatus != 0)
                        throw new InvalidOperationException("Download as " + EffectiveUser + " failed: " + (result.Error + result.Output).Trim());

                    var bytes = Convert.FromBase64String(Regex.Replace(result.Output, @"\s+", ""));
                    await fileStream.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
                }

                cancellationToken.ThrowIfCancellationRequested();
                if (File.Exists(destination))
                    File.Replace(temporaryPath, destination, null);
                else
                    File.Move(temporaryPath, destination);
            }
            finally
            {
                if (temporaryCreated && File.Exists(temporaryPath))
                    File.Delete(temporaryPath);
            }
        }

        public void Disconnect()
        {
            CloseSudoShell();
            if (_sshClient != null && _sshClient.IsConnected)
            {

                _sshClient.Disconnect();
            }
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            CloseSudoShell();
            _sshClient?.Dispose();
            _sshClient = null;
        }


        private void ThrowIfDisposed()
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(SshClinetWrapper));
        }

        // ------------------------------------------------------------------
        // Execution helpers
        // ------------------------------------------------------------------

        private struct ExecResult
        {
            public int ExitStatus;
            public string Output;
            public string Error;
        }

        /// <summary>Runs a command as the effective user in the tracked cwd and updates the cwd.</summary>
        private Task<ExecResult> RunTrackedAsync(string command, CancellationToken cancellationToken)
        {
            return IsSwitched
                ? RunInSudoShellAsync(command, cancellationToken)
                : RunExecAsync(command, cancellationToken);
        }

        /// <summary>Login user: one exec channel per command.</summary>
        private async Task<ExecResult> RunExecAsync(string command, CancellationToken cancellationToken)
        {
            var marker = "__SSH01_" + Guid.NewGuid().ToString("N") + "__";

            // POSIX sh. The command sits on its own lines inside { } so a trailing
            // comment or operator in it can't swallow the marker line.
            var script =
                "cd " + QuoteShellArgument(_cwd) + " || exit 1\n" +
                "{\n" + command + "\n} </dev/null\n" +
                "__ssh01_rc=$?\n" +
                "printf '\\n%s%s\\n' '" + marker + "' \"$(pwd)\"\n" +
                "exit $__ssh01_rc";

            ExecResult result;
            using (var cmd = _sshClient.CreateCommand(script))
            {
                await cmd.ExecuteAsync(cancellationToken).ConfigureAwait(false);
                result = new ExecResult
                {
                    ExitStatus = cmd.ExitStatus ?? -1,
                    Output = cmd.Result ?? "",
                    Error = cmd.Error ?? ""
                };
            }

            var output = result.Output;
            var idx = output.LastIndexOf("\n" + marker, StringComparison.Ordinal);
            if (idx >= 0)
            {
                var newCwd = output.Substring(idx + 1 + marker.Length).Trim('\r', '\n');
                if (!string.IsNullOrWhiteSpace(newCwd))
                    _cwd = newCwd;
                output = output.Substring(0, idx);
            }

            result.Output = output;
            return result;
        }

        /// <summary>Switched user: write the command into the live sudo session (stderr merged into stdout).</summary>
        private async Task<ExecResult> RunInSudoShellAsync(string command, CancellationToken cancellationToken)
        {
            var shell = _sudoShell;
            var id = Guid.NewGuid().ToString("N");
            var marker = "__SSH01_" + id + "__:";

            // Run in a subshell so "exit", "logout" etc. can't end the switched session;
            // the EXIT trap reports status, user and pwd even when the command exits early.
            var script =
                "(\n" +
                "trap 'printf \"\\n%s%s:%s:%s:%s\\n\" \"__SSH01_\" \"" + id + "__\" \"$?\" \"$(id -un)\" \"$(pwd)\"' EXIT\n" +
                "cd " + QuoteShellArgument(_cwd) + " 2>/dev/null || { echo " + QuoteShellArgument("cd: cannot enter " + _cwd) + "; exit 1; }\n" +
                "{\n" + command + "\n} </dev/null 2>&1\n" +
                ")";

            var expect = new Regex(
                Regex.Escape(marker) + @"(?<rc>\d+):(?<user>[^:\r\n]*):(?<cwd>[^\r\n]*)\r?\n",
                RegexOptions.CultureInvariant);

            shell.Write(script + "\n");

            string text;
            using (cancellationToken.Register(() => { try { shell.Write("\x03"); } catch { } }))
            {
                text = await Task.Run(() => shell.Expect(expect, Timeout.InfiniteTimeSpan, -1)).ConfigureAwait(false);
            }

            if (text == null)
            {
                var who = _switchedUser;
                RevertToLoginUser();
                throw new InvalidOperationException("The session for " + who + " closed; back to " + _loginUser + ".");
            }

            var m = expect.Match(text);
            var output = CleanTerminalText(text.Substring(0, m.Index));
            if (output.EndsWith("\n"))
                output = output.Substring(0, output.Length - 1);

            var user = m.Groups["user"].Value.Trim();
            var cwd = m.Groups["cwd"].Value.Trim();

            if (user != _switchedUser)
            {
                // The command ended the switched shell (e.g. "exit"/"logout").
                var who = _switchedUser;
                RevertToLoginUser();
                output += (output.Length > 0 ? "\n" : "") + "(" + who + "'s session ended; back to " + _loginUser + ")";
            }
            else if (!string.IsNullOrWhiteSpace(cwd))
            {
                _cwd = cwd;
            }

            return new ExecResult
            {
                ExitStatus = int.Parse(m.Groups["rc"].Value),
                Output = output,
                Error = ""
            };
        }

        private static string CleanTerminalText(string text)
        {
            return AnsiRegex.Replace(text ?? "", "").Replace("\r", "");
        }

        internal string ResolveRemotePath(string remotePath)
        {
            if (string.IsNullOrWhiteSpace(remotePath))
                throw new ArgumentException("Remote path is required", nameof(remotePath));
            if (remotePath.StartsWith("/"))
                return remotePath;
            return (_cwd ?? "").TrimEnd('/') + "/" + remotePath;
        }

        // helper methods

        private static string QuoteShellArgument(string value)
        {
            return "'" + value.Replace("'", "'\\''") + "'";
        }

        public string getCWD()
        {
            return _cwd ?? "not_set";
        }

        public string getBanner()
        {
            return _banner ?? "not_set";
        }


    }

    internal class SSHClient
    {
    }
}

