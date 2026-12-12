using Renci.SshNet.Common;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Shelly
{
    internal class Program
    {
        static async Task Main(string[] args)
        {
            try
            {
                Console.OutputEncoding = System.Text.Encoding.UTF8;
                if (args.Length != 1)
                {
                    Console.Error.WriteLine("Usage: SSH_01 <user@host>");
                    Environment.ExitCode = 1;
                    return;
                }

                string[] target = args[0].Split('@');
                if (target.Length != 2 || target.Any(part => string.IsNullOrWhiteSpace(part) || part.Any(char.IsWhiteSpace)))
                {
                    Console.Error.WriteLine("Invalid target. Usage: SSH_01 <user@host>");
                    Environment.ExitCode = 1;
                    return;
                }

                string username = target[0];
                string host = target[1];


                const int maxAttempts = 3;
                const string APP_TITLE = "\n\x1b[32mSSH Buddy...\x1b[0m\n";
                Console.Clear();
                Console.WriteLine(APP_TITLE);


                // Connect first: the server banner is printed as soon as it arrives, and the
                // password is asked for only when the server asks (never stored).
                using (var ssh = new SshClinetWrapper(
                    host,
                    username,
                    prompt => ShellyInput.ReadMasked(prompt),
                    banner => Console.WriteLine("\x1b[33m" + banner.TrimEnd('\r', '\n') + Environment.NewLine)))
                {
                    for (int attempt = 1; attempt <= maxAttempts; attempt++)
                    {
                        try
                        {
                            ssh.ConnectSsh();
                        }
                        catch (SshAuthenticationException ex)
                        {
                            Console.Error.WriteLine($"Authentication failed (attempt {attempt} of {maxAttempts}): {ex.Message}");
                            continue;
                        }
                        catch (OperationCanceledException)
                        {
                            Console.Error.WriteLine("Login cancelled.");
                            Environment.ExitCode = 1;
                            return;
                        }

                        Console.Clear();
                        Console.WriteLine(APP_TITLE);
                        Console.WriteLine($"Connected to \x1b[94m{username}@{host}\x1b[0m");
                        Console.WriteLine("Type 'help' for available commands.\n\n");


                        while (await ssh.UserInputAsync(async command =>
                        {
                            string result = await ssh.executeCommand(command);
                            if (!string.IsNullOrWhiteSpace(result))
                                ShellyExtentions.WriteResults(result);
                        })) ;
                        return;
                    }
                }

                Console.Error.WriteLine("Maximum login attempts reached.");
                Environment.ExitCode = 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(ex.Message);
                Environment.ExitCode = 1;
            }
        }

    }
}
