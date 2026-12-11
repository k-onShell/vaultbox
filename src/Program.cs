using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace VaultBox
{
    internal static class Program
    {
        private const string Usage =
@"Usage: vaultbox <vault-file> <command> [argument]

  init                  Create a new vault
  list                  List secret names
  set <name>            Store a secret (prompts for the value)
  get <name>            Print a secret
  generate <name> [n]   Store a random password of n characters (default 24)
  rm <name>             Delete a secret
  passwd                Change the vault password

Passwords are read from the terminal, or line by line from standard input.
They are never accepted as arguments, which other processes could see.";

        private static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine(Usage);
                return args.Length == 1 && (args[0] == "-h" || args[0] == "--help") ? 0 : 2;
            }
            try
            {
                return Run(args[0], args[1], args);
            }
            catch (Exception error)
            {
                if (!(error is VaultException || error is IOException || error is ArgumentException || error is UnauthorizedAccessException))
                    throw;
                Console.Error.WriteLine("vaultbox: " + error.Message);
                return 1;
            }
        }

        private static int Run(string path, string command, string[] args)
        {
            if (command == "init")
            {
                if (File.Exists(path)) throw new VaultException("refusing to overwrite " + path);
                Vault.Save(path, Vault.Seal(new Dictionary<string, string>(), ReadNewPassword()));
                Console.Error.WriteLine("Created " + path);
                return 0;
            }

            string password = ReadSecret("Vault password: ");
            SortedDictionary<string, string> secrets = Vault.Open(File.ReadAllBytes(path), password);
            switch (command)
            {
                case "list":
                    foreach (string name in secrets.Keys) Console.WriteLine(name);
                    return 0;
                case "get":
                    Console.WriteLine(secrets[Existing(secrets, args)]);
                    return 0;
                case "set":
                    secrets[Name(args)] = ReadSecret("Secret value: ");
                    break;
                case "generate":
                    int length = 24;
                    if (args.Length > 3 && !int.TryParse(args[3], out length))
                        throw new ArgumentException("length must be a number");
                    secrets[Name(args)] = PasswordGenerator.Generate(length);
                    break;
                case "rm":
                    secrets.Remove(Existing(secrets, args));
                    break;
                case "passwd":
                    password = ReadNewPassword();
                    break;
                default:
                    throw new ArgumentException("unknown command: " + command);
            }
            Vault.Save(path, Vault.Seal(secrets, password));
            Console.Error.WriteLine("Saved");
            return 0;
        }

        private static string Name(string[] args)
        {
            if (args.Length < 3 || args[2].Trim().Length == 0) throw new ArgumentException("a secret name is required");
            return args[2];
        }

        private static string Existing(IDictionary<string, string> secrets, string[] args)
        {
            string name = Name(args);
            if (!secrets.ContainsKey(name)) throw new VaultException("no secret named " + name);
            return name;
        }

        private static string ReadNewPassword()
        {
            string password = ReadSecret("New vault password: ");
            if (password.Length < 12) throw new ArgumentException("use at least 12 characters");
            if (ReadSecret("Repeat password: ") != password) throw new ArgumentException("passwords do not match");
            return password;
        }

        private static string ReadSecret(string prompt)
        {
            if (Console.IsInputRedirected)
            {
                string line = Console.In.ReadLine();
                if (line == null) throw new ArgumentException("unexpected end of input");
                return line;
            }
            Console.Error.Write(prompt);
            var typed = new StringBuilder();
            while (true)
            {
                ConsoleKeyInfo key = Console.ReadKey(true);
                if (key.Key == ConsoleKey.Enter) break;
                if (key.Key == ConsoleKey.Backspace)
                {
                    if (typed.Length > 0) typed.Length--;
                }
                else if (!char.IsControl(key.KeyChar)) typed.Append(key.KeyChar);
            }
            Console.Error.WriteLine();
            return typed.ToString();
        }
    }
}
