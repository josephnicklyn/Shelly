using Renci.SshNet;
using Renci.SshNet.Common;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Shelly
{
    public static class ShellyExtentions
    {
        private static readonly List<string> LOCAL_COMMANDS = new List<string> { "upload", "download", "cls", "clear", "edit", "help", "exit", "create", "dir", "chdir", "suedit" };
        private const string INDENT = "    ";
        private const string RESULT_COLOR = "32";
        private const string ERROR_COLOR = "91";
        private const string INFO_COLOR = "94";
        private const string RESET_COLOR = "\u001b[0m";

        private const string FMT_KEY_COLOR = "\u001b[33m";

        private static string previous_cmd = null;


        private const string HELP_TEXT =
            "\x1b[0mLocal commands: \x1b[94mupload, download, cls, clear, edit, suedit, create, dir, chdir, help, exit\n\n" +
            "\x1b[0;37mupload    \x1b[33m[ local_path ] [ remote_path ]     (upload local file|directory)\n" +
            "\x1b[0;37mdownload  \x1b[33m[ local_path ] [ remote_path ]     (download remote file|directory)\n" +
            "\x1b[0;37medit      \x1b[33m[ remote_file ]                    (edit an existing file)\n" +
            "\x1b[0;37msuedit    \x1b[33m[ user ] [ remote_file ]           (edit as user via sudo su)\n" +
            "\x1b[0;37mcreate    \x1b[33m[ remote_file ]                    (new file; refuses to overwrite)\n" +
            "\x1b[0;37mdir       \x1b[33m[ local_path ]                     (show local files; wildcards ok)\n" +
            "\x1b[0;37mchdir     \x1b[33m[ local_path ]                     (change/show local dir)\n\n" +
            "\x1b[2;37m    Relative local paths (upload sources, download destinations)\n" +
            "\x1b[2;37m    are resolved against the local directory set by chdir.\n" +
            "\x1b[2;37m    Destinations must be existing directories; quote paths\n" +
            "\x1b[2;37m    containing spaces. Specify files explicitly (no wildcards). \n" +
            "\x1b[2;37m    Existing files are overwritten.\n\n" +

            "\x1b[33mSwitch user:  sudo su - <user>   (the only sudo form supported)\n" +
            "\x1b[33mexit while switched returns to the login user; exit otherwise quits.\n" +
            "\x1b[33msuedit uses the current remote directory and restores the current user.\n" +
            "\x1b[33mIt authenticates via sudo as the login user when required.\n\n" +
            "\x1b[93mKey bindings\n" +
            "\x1b[33mTab completes remote paths accessible to the current user (not ~);\n" +
            "\x1b[33mafter dir/chdir it completes local paths instead.\n";


        // The one and only accepted sudo form: "sudo su - <user>" with an explicit user name.
        private static readonly Regex SUDO_SU_REGEX = new Regex(
            @"^sudo\s+su\s+-\s+(?<user>[A-Za-z_][A-Za-z0-9._-]{0,31}\$?)$",
            RegexOptions.CultureInvariant);

        // "sudo" in command position anywhere in the line: start, after ; & | ( ` $( or newline,
        // optionally behind VAR=value prefixes, a path (/usr/bin/sudo) or wrappers (env, exec, xargs ...).
        private static readonly Regex SUDO_ANYWHERE_REGEX = new Regex(
            @"(?:^|[;&|(`\n]|\$\()\s*" +
            @"(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*" +
            @"(?:(?:\S*/)?(?:env|exec|command|builtin|nohup|xargs|time|nice|ionice|timeout|stdbuf|setsid|doas)\b[^;&|\n]*?\s)?" +
            @"(?:\S*/)?sudo(?:\s|$|[;&|)])",
            RegexOptions.CultureInvariant);

        private const string SUDO_REJECTED =
            "Only 'sudo su - <user>' is supported (explicit user name required). " +
            "'sudo -i', 'sudo su', 'sudo su -' and other sudo commands are not allowed.";

        internal static async Task<string> executeCommand(this SshClinetWrapper ssh, string command)
        {
            if (string.IsNullOrWhiteSpace(command))
                throw new ArgumentException("Command is required", nameof(command));

            var trimmed = command.Trim();
            var parts = trimmed.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            var cmd = parts[0];

            // --- sudo: only "sudo su - <user>" -------------------------------
            var sudoSu = SUDO_SU_REGEX.Match(trimmed);
            if (sudoSu.Success)
            {
                await BeginSudoAsync(ssh, sudoSu.Groups["user"].Value);
                return "";
            }

            if (IsSudoInvocation(trimmed))
            {
                WriteResults(SUDO_REJECTED, ERROR_COLOR);
                return "";
            }

            if (LOCAL_COMMANDS.Contains(cmd))
            {
                previous_cmd = null;
                switch (cmd)
                {
                    case "cls":
                    case "clear":
                        Console.Clear();
                        return "";
                    case "help":
                        WriteResultsFmt(HELP_TEXT);
                        return "";
                    case "exit":
                        if (ssh.IsSwitched)
                        {
                            var was = ssh.EffectiveUser;
                            ssh.RevertToLoginUser();
                            WriteResults($"Left {was}, back to {ssh.LoginUser}", INFO_COLOR);
                            return "";
                        }
                        Console.Write("Exiting...");
                        Environment.Exit(0);
                        return "";
                    case "upload":
                        await TransferFilesAsync(ssh, trimmed, true);
                        return "";
                    case "download":
                        await TransferFilesAsync(ssh, trimmed, false);
                        return "";
                    case "edit":
                        await EditFileAsync(ssh, trimmed, false, false);
                        return "";
                    case "suedit":
                        await EditFileAsync(ssh, trimmed, false, true);
                        return "";
                    case "create":
                        await EditFileAsync(ssh, trimmed, true, false);
                        return "";
                    case "dir":
                        ListLocalDirectory(trimmed);
                        return "";
                    case "chdir":
                        ChangeLocalDirectory(trimmed);
                        return "";
                }


                return $"Local command '{cmd}' is not implemented.";
            }
            previous_cmd = cmd;
            // Remote command: runs as the effective user in the tracked cwd ("cd" persists).
            return await ssh.RunCommandAsync(command);
        }

        /// <summary>True if "sudo" appears in command position anywhere in the line.</summary>
        internal static bool IsSudoInvocation(string command)
        {
            return !string.IsNullOrEmpty(command) && SUDO_ANYWHERE_REGEX.IsMatch(command);
        }

        public static void WriteResults(string result, string color = RESULT_COLOR, string indent = INDENT)
        {
            if (string.IsNullOrWhiteSpace(result))
                return;

            if (result.Contains(": Permission denied"))
            {
                result = result.Replace("Permission denied", "\x1b[1;31mPermission denied\x1b[0m");
            }
            else if (previous_cmd == "cat")
            {
                color = $"3;{color}";
            }

            result = $"\n{indent}\x1b[0;{color}m{result.Replace("\n", $"\n{indent}")}{RESET_COLOR}";
            Console.WriteLine(result);

        }

        public static void WriteResultsFmt(string result, string indent = INDENT)
        {
            if (string.IsNullOrWhiteSpace(result))
                return;

            result = $"\n{indent}{result.Replace("\n", $"\n{indent}")}{RESET_COLOR}\n";

            Console.WriteLine(result);
        }
        private static string[] ParseTransferArguments(string command)
        {
            var arguments = new List<string>();
            var current = new StringBuilder();
            char quote = '\0';
            bool started = false;

            foreach (char c in command)
            {
                if (quote != '\0')
                {
                    if (c == quote)
                        quote = '\0';
                    else
                        current.Append(c);
                }
                else if (c == '"' || c == '\'')
                {
                    quote = c;
                    started = true;
                }
                else if (char.IsWhiteSpace(c))
                {
                    if (started)
                    {
                        arguments.Add(current.ToString());
                        current.Clear();
                        started = false;
                    }
                }
                else
                {
                    current.Append(c);
                    started = true;
                }
            }

            if (quote != '\0')
                throw new ArgumentException("Unclosed quote in command.");
            if (started)
                arguments.Add(current.ToString());

            return arguments.Skip(1).ToArray();
        }

        private static async Task TransferFilesAsync(SshClinetWrapper ssh, string command, bool upload)
        {
            string[] args;
            try
            {
                args = ParseTransferArguments(command);
            }
            catch (ArgumentException ex)
            {
                WriteResults(ex.Message, ERROR_COLOR);
                return;
            }

            if (args.Length < 2 || args.Any(string.IsNullOrWhiteSpace))
            {
                WriteResults(upload
                    ? "Usage: upload <local-file>... <remote-directory>"
                    : "Usage: download <remote-file>... <local-directory>", ERROR_COLOR);
                return;
            }

            var destination = args[args.Length - 1];
            if (!upload && !Directory.Exists(destination))
            {
                WriteResults("Local destination directory does not exist: " + destination, ERROR_COLOR);
                return;
            }

            foreach (var source in args.Take(args.Length - 1))
            {
                try
                {
                    if (upload)
                    {
                        string name = Path.GetFileName(source);
                        if (string.IsNullOrEmpty(name) || name == "." || name == "..")
                            throw new ArgumentException("A local file path is required.");
                        string remotePath = destination.TrimEnd('/') + "/" + name;
                        await ssh.UploadFileAsync(source, remotePath);
                        WriteResults($"Uploaded {source} -> {remotePath}", RESULT_COLOR);
                    }
                    else
                    {
                        int separator = source.LastIndexOf('/');
                        string name = source.Substring(separator + 1);
                        if (string.IsNullOrEmpty(name) || name == "." || name == ".." ||
                            name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                            throw new ArgumentException("Remote path must end in a valid local filename.");
                        string localPath = Path.Combine(destination, name);
                        await ssh.DownloadFileAsync(localPath, source);
                        WriteResults($"Downloaded {source} -> {localPath}", RESULT_COLOR);
                    }
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                    ex is ArgumentException || ex is NotSupportedException || ex is InvalidOperationException ||
                    ex is SshException || ex is SocketException || ex is TimeoutException || ex is FormatException)
                {
                    WriteResults($"Could not {(upload ? "upload" : "download")} {source}: {ex.Message}", ERROR_COLOR);
                }
            }
        }

        private static async Task EditFileAsync(SshClinetWrapper ssh, string command, bool create, bool asUser)
        {
            string verb = asUser ? "suedit" : create ? "create" : "edit";
            string[] args;
            try
            {
                args = ParseTransferArguments(command);
            }
            catch (ArgumentException ex)
            {
                WriteResults(ex.Message, ERROR_COLOR);
                return;
            }

            if (args.Length != (asUser ? 2 : 1) || args.Any(string.IsNullOrWhiteSpace))
            {
                WriteResults("Usage: " + verb + (asUser ? " <user>" : "") + " <remote-file>", ERROR_COLOR);
                return;
            }

            string targetUser = asUser ? args[0] : null;
            string remotePath = args[asUser ? 1 : 0];
            string localPath = null;
            bool editorOpened = false;
            bool keepLocal = false;
            IDisposable userSession = null;
            try
            {
                if (asUser)
                {
                    remotePath = ssh.ResolveRemotePath(remotePath);
                    ssh.PasswordPrompt = ShellyInput.ReadMasked;
                    userSession = await ssh.BeginTemporaryUserAsync(targetUser);
                }

                if (create && await ssh.RemotePathExistsAsync(remotePath))
                {
                    WriteResults("Remote file already exists: " + remotePath + " (use edit instead)", ERROR_COLOR);
                    return;
                }

                localPath = Path.GetTempFileName();
                if (!create)
                    await ssh.DownloadFileAsync(localPath, remotePath);
                byte[] originalHash = HashFile(localPath);

                using (var process = Process.Start(new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.SystemDirectory, "notepad.exe"),
                    Arguments = "\"" + localPath + "\"",
                    UseShellExecute = false
                }))
                {
                    if (process == null)
                        throw new InvalidOperationException("Could not start Notepad.");
                }
                editorOpened = true;

                WriteResults("Save and close the file in Notepad, then press Enter to upload, or type cancel to discard.", INFO_COLOR);
                string response;
                while (true)
                {
                    response = Console.ReadLine();
                    if (response == null)
                    {
                        keepLocal = true;
                        WriteResults("Input ended; the local copy was kept at: " + localPath, ERROR_COLOR);
                        return;
                    }
                    if (string.IsNullOrWhiteSpace(response) ||
                        string.Equals(response.Trim(), "cancel", StringComparison.OrdinalIgnoreCase))
                        break;
                    WriteResults("Press Enter to upload, or type cancel to discard.", INFO_COLOR);
                }

                if (string.Equals(response.Trim(), "cancel", StringComparison.OrdinalIgnoreCase))
                {
                    WriteResults(create ? "Create cancelled; no file uploaded." : "Edit cancelled; no changes uploaded.", INFO_COLOR);
                    return;
                }

                if (create)
                {
                    if (await ssh.RemotePathExistsAsync(remotePath))
                    {
                        keepLocal = true;
                        WriteResults("Remote file was created meanwhile: " + remotePath +
                            "\nNot overwritten; local copy kept at: " + localPath, ERROR_COLOR);
                        return;
                    }
                }
                else if (originalHash.SequenceEqual(HashFile(localPath)))
                {
                    WriteResults("No changes to upload.", INFO_COLOR);
                    return;
                }

                await ssh.UploadFileAsync(localPath, remotePath);
                WriteResults((create ? "Created remote file: " : "Updated remote file: ") + remotePath, RESULT_COLOR);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                ex is ArgumentException || ex is NotSupportedException || ex is InvalidOperationException ||
                ex is SshException || ex is SocketException || ex is TimeoutException ||
                ex is FormatException || ex is Win32Exception || ex is CryptographicException)
            {
                keepLocal = editorOpened && localPath != null && File.Exists(localPath);
                WriteResults("Could not " + verb + " " + remotePath + ": " + ex.Message +
                    (keepLocal ? "\nLocal copy kept at: " + localPath : ""), ERROR_COLOR);
            }
            finally
            {
                userSession?.Dispose();
                if (!keepLocal && localPath != null)
                {
                    try
                    {
                        File.Delete(localPath);
                    }
                    catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                    {
                        WriteResults("Could not remove local copy " + localPath + ": " + ex.Message, ERROR_COLOR);
                    }
                }
            }
        }

        private static string[] ParseLocalArguments(string command, string usage)
        {
            string[] args;
            try
            {
                args = ParseTransferArguments(command);
            }
            catch (ArgumentException ex)
            {
                WriteResults(ex.Message, ERROR_COLOR);
                return null;
            }
            if (args.Length > 1 || args.Any(string.IsNullOrWhiteSpace))
            {
                WriteResults("Usage: " + usage, ERROR_COLOR);
                return null;
            }
            return args;
        }

        private static void ListLocalDirectory(string command)
        {
            var args = ParseLocalArguments(command, "dir [local-path | local-path\\pattern]");
            if (args == null)
                return;

            try
            {
                string arg = Environment.ExpandEnvironmentVariables(args.Length == 0 ? "." : args[0]);
                string directory;
                string pattern = "*";
                string target;
                if (arg.IndexOfAny(new[] { '*', '?' }) >= 0)
                {
                    // .NET Framework's GetFullPath rejects wildcards, so split them off first.
                    int separator = Math.Max(arg.LastIndexOf('\\'), arg.LastIndexOf('/'));
                    if (separator < 0 && arg.Length >= 2 && arg[1] == ':')
                        separator = 1;
                    pattern = arg.Substring(separator + 1);
                    string parent = separator < 0 ? "." : arg.Substring(0, separator + 1);
                    if (parent.IndexOfAny(new[] { '*', '?' }) >= 0)
                        throw new ArgumentException("Wildcards are only supported in the last path segment.");
                    directory = Path.GetFullPath(parent);
                    if (directory.Length > Path.GetPathRoot(directory).Length)
                        directory = directory.TrimEnd('\\', '/');
                    target = Path.Combine(directory, pattern);
                    if (!Directory.Exists(directory))
                        throw new DirectoryNotFoundException("Local path not found: " + directory);
                }
                else
                {
                    target = Path.GetFullPath(arg);
                    directory = target;
                    if (!Directory.Exists(target))
                    {
                        // "dir file.txt": list the matching entry of the parent directory.
                        directory = Path.GetDirectoryName(target);
                        pattern = Path.GetFileName(target);
                        if (directory == null || string.IsNullOrEmpty(pattern) || !Directory.Exists(directory))
                            throw new DirectoryNotFoundException("Local path not found: " + target);
                    }
                }

                var entries = new DirectoryInfo(directory).EnumerateFileSystemInfos(pattern)
                    .Where(e => (e.Attributes & (FileAttributes.Hidden | FileAttributes.System)) == 0)
                    .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (entries.Count == 0)
                {
                    WriteResults("File Not Found: " + target, ERROR_COLOR);
                    return;
                }

                var output = new StringBuilder();
                output.Append("\x1b[0;37m Directory of ").Append(directory).Append("\n\n");
                long totalBytes = 0;
                int files = 0, dirs = 0;
                foreach (var entry in entries)
                {
                    var time = entry.LastWriteTime;
                    output.Append("\x1b[0;37m").Append(time.ToString("d").PadRight(12)).Append(time.ToString("t").PadRight(10));
                    if ((entry.Attributes & FileAttributes.Directory) != 0)
                    {
                        dirs++;
                        output.Append("\x1b[94m").Append("<DIR>".PadRight(16)).Append(entry.Name).Append('\n');
                    }
                    else
                    {
                        long length = ((FileInfo)entry).Length;
                        files++;
                        totalBytes += length;
                        output.Append(length.ToString("N0").PadLeft(14)).Append("  \x1b[32m").Append(entry.Name).Append('\n');
                    }
                }
                output.Append("\x1b[0;37m").Append(files.ToString().PadLeft(16)).Append(" File(s) ")
                      .Append(totalBytes.ToString("N0").PadLeft(14)).Append(" bytes\n")
                      .Append(dirs.ToString().PadLeft(16)).Append(" Dir(s)");
                WriteResultsFmt(output.ToString());
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                ex is ArgumentException || ex is NotSupportedException || ex is System.Security.SecurityException)
            {
                WriteResults("dir: " + ex.Message, ERROR_COLOR);
            }
        }

        private static void ChangeLocalDirectory(string command)
        {
            var args = ParseLocalArguments(command, "chdir [local-directory]");
            if (args == null)
                return;

            if (args.Length == 0)
            {
                WriteResults(Environment.CurrentDirectory, INFO_COLOR);
                return;
            }

            try
            {
                string target = Path.GetFullPath(Environment.ExpandEnvironmentVariables(args[0]));
                if (!Directory.Exists(target))
                    throw new DirectoryNotFoundException("Local directory not found: " + target);
                Environment.CurrentDirectory = ActualDirectoryCasing(target);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                ex is ArgumentException || ex is NotSupportedException || ex is System.Security.SecurityException)
            {
                WriteResults("chdir: " + ex.Message, ERROR_COLOR);
            }
        }

        // "chdir my folder" should show "My Folder" in the prompt, as Explorer and cmd do.
        private static string ActualDirectoryCasing(string path)
        {
            var directory = new DirectoryInfo(path);
            if (directory.Parent == null)
            {
                string root = directory.FullName;
                return root.Length >= 2 && root[1] == ':' ? char.ToUpperInvariant(root[0]) + root.Substring(1) : root;
            }
            try
            {
                var actual = directory.Parent.EnumerateDirectories(directory.Name).FirstOrDefault();
                return Path.Combine(ActualDirectoryCasing(directory.Parent.FullName), actual != null ? actual.Name : directory.Name);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
            {
                return directory.FullName;
            }
        }

        private static byte[] HashFile(string path)
        {
            using (var sha256 = SHA256.Create())
            using (var stream = File.OpenRead(path))
                return sha256.ComputeHash(stream);
        }

        private static async Task BeginSudoAsync(SshClinetWrapper ssh, string user)
        {
            try
            {
                // Treated as a rotating password: asked every time sudo asks, never stored.
                ssh.PasswordPrompt = ShellyInput.ReadMasked;
                await ssh.SwitchUserAsync(user);
                WriteResults(ssh.IsSwitched
                    ? $"Now running as {ssh.EffectiveUser} (type 'exit' to return to {ssh.LoginUser})"
                    : $"Back to {ssh.LoginUser}", INFO_COLOR);
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is ArgumentException)
            {
                WriteResults(ex.Message, ERROR_COLOR);
            }
        }
    }
}
