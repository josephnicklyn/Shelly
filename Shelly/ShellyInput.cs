using Renci.SshNet.Common;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace Shelly
{
    public static class ShellyInput
    {

        private static readonly List<string> COMMAND_HISTORY = new List<string>();

        private sealed class InputState
        {
            public int Caret;
            public int ScrollLeft;
            public StringBuilder Value = new StringBuilder();
        }

        public static void AddToCommandHistory(string command)
        {
            if (string.IsNullOrWhiteSpace(command))
                return;

            COMMAND_HISTORY.RemoveAll(entry => entry == command);
            COMMAND_HISTORY.Add(command);
        }

        private sealed class CompletionWord
        {
            public string Value;
            public char Quote;
            public bool IsLocalCommand;
            public string LocalPathCommand; // "dir"/"chdir": complete Windows paths, not remote ones
        }

        private static List<SshClinetWrapper.PathCompletion> CompleteLocalPath(string directory, string prefix, bool directoriesOnly)
        {
            string full = Path.GetFullPath(Environment.ExpandEnvironmentVariables(string.IsNullOrEmpty(directory) ? "." : directory));
            return new DirectoryInfo(full).EnumerateFileSystemInfos()
                .Where(e => e.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                .Select(e => new SshClinetWrapper.PathCompletion
                {
                    Name = e.Name,
                    IsDirectory = (e.Attributes & FileAttributes.Directory) != 0
                })
                .Where(m => !directoriesOnly || m.IsDirectory)
                .ToList();
        }

        private static CompletionWord GetCompletionWord(string input, int caret)
        {
            string[] parts = input.TrimStart().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            string localPathCommand = parts.Length > 0 && (parts[0] == "dir" || parts[0] == "chdir") ? parts[0] : null;
            bool local = localPathCommand != null ||
                (parts.Length > 0 && (parts[0] == "edit" || parts[0] == "suedit" || parts[0] == "create" || parts[0] == "upload" || parts[0] == "download"));
            var value = new StringBuilder();
            char quote = '\0';
            bool unsupported = false;
            for (int i = 0; i < caret; i++)
            {
                char c = input[i];
                if (!local && c == '\\' && quote != '\'')
                {
                    if (i + 1 >= caret)
                        return null;
                    char next = input[i + 1];
                    if (quote == '\0' || next == '$' || next == '`' || next == '"' || next == '\\')
                    {
                        value.Append(next);
                        i++;
                        continue;
                    }
                }

                if (quote != '\0')
                {
                    if (c == quote)
                        quote = '\0';
                    else
                    {
                        if (!local && quote == '"' && (c == '$' || c == '`'))
                            unsupported = true;
                        value.Append(c);
                    }
                }
                else if (c == '\'' || c == '"')
                    quote = c;
                else if (char.IsWhiteSpace(c) || (!local && ";&|()<>".IndexOf(c) >= 0))
                {
                    value.Clear();
                    unsupported = false;
                }
                else
                {
                    if (!local && "$`*?[".IndexOf(c) >= 0)
                        unsupported = true;
                    value.Append(c);
                }
            }

            if (unsupported || (!local && value.Length > 0 && value[0] == '~'))
                return null;
            return new CompletionWord { Value = value.ToString(), Quote = quote, IsLocalCommand = local, LocalPathCommand = localPathCommand };
        }

        private static string CommonPrefix(List<string> values, bool ignoreCase = false)
        {
            string first = values[0];
            int length = first.Length;
            foreach (string value in values)
            {
                length = Math.Min(length, value.Length);
                int i = 0;
                while (i < length && (first[i] == value[i] ||
                    (ignoreCase && char.ToUpperInvariant(first[i]) == char.ToUpperInvariant(value[i]))))
                    i++;
                length = i;
            }
            if (length > 0 && char.IsHighSurrogate(first[length - 1]))
                length--;
            return first.Substring(0, length);
        }

        private static string EscapeCompletionSuffix(string suffix, char quote, bool local)
        {
            if (local)
            {
                bool wrap = quote == '\0' && suffix.Any(c => char.IsWhiteSpace(c) || c == '\'' || c == '"');
                char activeQuote = wrap ? '"' : quote;
                var result = new StringBuilder();
                if (wrap)
                    result.Append(activeQuote);
                foreach (char c in suffix)
                {
                    if (activeQuote != '\0' && c == activeQuote)
                    {
                        char other = activeQuote == '"' ? '\'' : '"';
                        result.Append(activeQuote).Append(other).Append(c).Append(other).Append(activeQuote);
                    }
                    else
                        result.Append(c);
                }
                if (wrap)
                    result.Append(activeQuote);
                return result.ToString();
            }

            var escaped = new StringBuilder();
            foreach (char c in suffix)
            {
                if (quote == '\'' && c == '\'')
                    escaped.Append("'\\''");
                else
                {
                    if ((quote == '"' && "$`\"\\".IndexOf(c) >= 0) ||
                        (quote == '\0' && " \t\\'\"$`;&|()<>*?[]!#~".IndexOf(c) >= 0))
                        escaped.Append('\\');
                    escaped.Append(c);
                }
            }
            return escaped.ToString();
        }

        private static async Task<string> ReadLineAsync(SshClinetWrapper ssh = null, bool masked = false)
        {
            int col = 0;
            int row = 0;
            int scroll_width = 0;

            void SetInputPosition()
            {
                int buffer_width = Console.BufferWidth;
                col = Console.CursorLeft;
                row = Console.CursorTop;
                scroll_width = buffer_width - 3 - col;
                if (scroll_width < 40)
                {
                    // from experience when deep in the directory structure, we need more space for input
                    // so we will place it below the current line.

                    Console.WriteLine();
                    col = Math.Min(4, buffer_width - 1);
                    row = Console.CursorTop;
                    scroll_width = Math.Max(1, buffer_width - col - 3);
                }
            }

            SetInputPosition();
            int historyIndex = COMMAND_HISTORY.Count;
            var states = new InputState[COMMAND_HISTORY.Count + 1];
            states[historyIndex] = new InputState();
            string lastTabText = null;
            int lastTabCaret = -1;
            List<SshClinetWrapper.PathCompletion> lastMatches = null;
            char lastSeparator = '/';

            Console.Write("\x1b[2 q");
            void render()
            {
                var state = states[historyIndex];
                var sb = state.Value;
                var s_caret = state.Caret;
                var scroll_left = state.ScrollLeft;

                Console.CursorVisible = false; // reduce flickering while rendering
                // Leave a cell for the caret when it is at the end of the visible text.
                scroll_left = Math.Min(scroll_left, Math.Max(0, sb.Length - scroll_width + 1));
                if (s_caret < scroll_left)
                    scroll_left = s_caret;
                else if (s_caret >= scroll_left + scroll_width)
                    scroll_left = s_caret - scroll_width + 1;
                state.ScrollLeft = scroll_left;

                Console.SetCursorPosition(col, row);
                Console.BackgroundColor = ConsoleColor.Black;
                Console.ForegroundColor = ConsoleColor.Gray;
                var substr = sb.ToString().Substring(scroll_left, Math.Min(scroll_width, sb.Length - scroll_left));
                if (masked) // mask only the typed characters, not the padding
                    substr = new string('●', substr.Length);
                substr += new string(' ', scroll_width - substr.Length);
                Console.Write(substr);
                Console.ResetColor();

                Console.SetCursorPosition(col + s_caret - scroll_left, row);
                Console.CursorVisible = true;

            }

            render();
            Console.CursorVisible = true;

            void ShowCompletionOutput(Action write)
            {
                Console.SetCursorPosition(0, row);
                Console.WriteLine();
                write();
                WritePrompt(ssh);
                SetInputPosition();
            }

            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(intercept: true);

                if (key.Key != ConsoleKey.Tab)
                {
                    lastTabText = null;
                    lastMatches = null;
                }

                switch (key.Key)
                {
                    case ConsoleKey.Tab:
                        if (masked || ssh == null)
                            continue;

                        var state = states[historyIndex];
                        string input = state.Value.ToString();
                        if (lastMatches != null && lastTabText == input && lastTabCaret == state.Caret)
                        {
                            ShowCompletionOutput(() =>
                            {
                                foreach (var match in lastMatches)
                                    Console.WriteLine("  " + match.Name + (match.IsDirectory ? lastSeparator.ToString() : ""));
                            });
                            break;
                        }

                        var word = GetCompletionWord(input, state.Caret);
                        if (word == null)
                        {
                            ShowCompletionOutput(() => ShellyExtentions.WriteResults(
                                "Completion does not support shell expansions or incomplete escapes.", "94"));
                            break;
                        }
                        try
                        {
                            bool localPath = word.LocalPathCommand != null;
                            char separator = localPath ? '\\' : '/';
                            int slash = localPath
                                ? Math.Max(word.Value.LastIndexOf('\\'), word.Value.LastIndexOf('/'))
                                : word.Value.LastIndexOf('/');
                            if (localPath && slash < 0 && word.Value.Length >= 2 && word.Value[1] == ':')
                                slash = 1; // drive-relative, e.g. "D:fo"
                            string directory = slash < 0 ? "" : word.Value.Substring(0, slash + 1);
                            string prefix = word.Value.Substring(slash + 1);
                            var matches = localPath
                                ? CompleteLocalPath(directory, prefix, word.LocalPathCommand == "chdir")
                                : await ssh.CompleteRemotePathAsync(directory, prefix);
                            if (localPath)
                                matches.Sort((a, b) => StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name));
                            else
                                matches.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
                            if (matches.Count == 0)
                                continue;

                            var names = matches.Select(m => m.Name + (m.IsDirectory ? separator.ToString() : "")).ToList();
                            string common = CommonPrefix(names, localPath);
                            // Windows names are case-insensitive: keep what was typed, append the rest.
                            if (!common.StartsWith(prefix, localPath ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                                throw new InvalidOperationException("Invalid completion prefix.");
                            lastSeparator = separator;
                            string suffix = common.Substring(prefix.Length);
                            string insertion = EscapeCompletionSuffix(suffix, word.Quote, word.IsLocalCommand);
                            if (matches.Count == 1 && !matches[0].IsDirectory && state.Caret == state.Value.Length)
                                insertion += (word.Quote == '\0' ? "" : word.Quote.ToString()) + " ";
                            state.Value.Insert(state.Caret, insertion);
                            state.Caret += insertion.Length;

                            lastMatches = matches.Count > 1 ? matches : null;
                            lastTabText = state.Value.ToString();
                            lastTabCaret = state.Caret;
                        }
                        catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                            ex is ArgumentException || ex is InvalidOperationException || ex is SshException ||
                            ex is NotSupportedException || ex is System.Security.SecurityException ||
                            ex is SocketException || ex is TimeoutException || ex is FormatException)
                        {
                            lastMatches = null;
                            ShowCompletionOutput(() => ShellyExtentions.WriteResults("Completion failed: " + ex.Message, "91"));
                        }
                        break;
                    case ConsoleKey.Home:
                        states[historyIndex].Caret = 0;
                        break;
                    case ConsoleKey.End:
                        states[historyIndex].Caret = states[historyIndex].Value.Length;
                        break;
                    case ConsoleKey.LeftArrow:
                        if (states[historyIndex].Caret > 0)
                            states[historyIndex].Caret--;
                        break;
                    case ConsoleKey.RightArrow:
                        if (states[historyIndex].Caret < states[historyIndex].Value.Length)
                            states[historyIndex].Caret++;
                        break;
                    case ConsoleKey.Backspace:
                        if (states[historyIndex].Caret > 0)
                        {
                            states[historyIndex].Value.Remove(states[historyIndex].Caret - 1, 1);
                            states[historyIndex].Caret--;
                        }
                        break;
                    case ConsoleKey.Enter:
                        var c_value = states[historyIndex].Value.ToString();
                        states[historyIndex].Caret = states[historyIndex].Value.Length;
                        render();
                        Console.WriteLine();
                        if (!masked) // never put a password in the history
                            AddToCommandHistory(c_value);
                        return c_value;
                    case ConsoleKey.Escape:
                        if (masked) // cancel the password prompt
                        {
                            Console.WriteLine();
                            return null;
                        }
                        continue;
                    case ConsoleKey.UpArrow:
                    case ConsoleKey.DownArrow:
                        {
                            if (masked) // no history recall while typing a password
                                break;
                            if (key.Key == ConsoleKey.UpArrow && historyIndex > 0)
                                historyIndex--;
                            else if (key.Key == ConsoleKey.DownArrow && historyIndex < COMMAND_HISTORY.Count)
                                historyIndex++;

                            if (states[historyIndex] == null)
                            {
                                string command = COMMAND_HISTORY[historyIndex];
                                states[historyIndex] = new InputState
                                {
                                    Value = new StringBuilder(command),
                                    Caret = command.Length
                                };
                            }
                        }
                        break;
                    case ConsoleKey.Delete:
                        if (states[historyIndex].Caret < states[historyIndex].Value.Length)
                            states[historyIndex].Value.Remove(states[historyIndex].Caret, 1);
                        break;
                    default:
                        if (char.IsControl(key.KeyChar))
                            continue;
                        states[historyIndex].Value.Insert(states[historyIndex].Caret, key.KeyChar);
                        states[historyIndex].Caret++;
                        break;
                }

                render();
            }

        }

        /// <summary>
        /// Shows <paramref name="prompt"/> and reads a masked line (used for the sudo password).
        /// Returns null if the user presses Esc. Never added to the command history.
        /// </summary>
        internal static string ReadMasked(string prompt)
        {
            Console.Write($"\x1b[93m{prompt}\x1b[0m");
            return ReadLineAsync(masked: true).GetAwaiter().GetResult();
        }

        private static void WritePrompt(SshClinetWrapper ssh)
        {
            var userColor = ssh.IsSwitched ? "95" : "96";
            // Console.Write($"\x1b[{userColor}m{ssh.EffectiveUser}\x1b[0m:\x1b[93m{ssh.getCWD()}\x1b[0m " +
            //     $"\x1b[90m[{Environment.CurrentDirectory}]\x1b[0m > ");

            Console.Write(
               $"\n\x1b[3;90m{Environment.CurrentDirectory}\x1b[0m" +
               $"\r\n\x1b[{userColor}m{ssh.EffectiveUser}\x1b[0m:\x1b[93m{ssh.getCWD()}\x1b[0m > "
            );

        }

        internal static async Task<bool> UserInputAsync(this SshClinetWrapper ssh, Func<string, Task> onCommand, bool masked = false)
        {
            WritePrompt(ssh);
            string command = await ReadLineAsync(ssh, masked);

            if (command == null)
                return false;

            // "exit" while switched drops back to the login user (handled in SshExtensions);
            // only quit the program when running as the login user.
            if (!ssh.IsSwitched && string.Equals(command.Trim(), "exit", StringComparison.OrdinalIgnoreCase))
                return false;

            if (string.IsNullOrWhiteSpace(command))
                return true;

            await onCommand(command);
            return true;
        }

    }
}
