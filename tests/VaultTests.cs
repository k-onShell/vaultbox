using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace VaultBox.Tests
{
    internal static class VaultTests
    {
        private const string Password = "correct horse battery staple";
        private const int Iterations = 100000; // the minimum, to keep tests quick
        private static readonly Dictionary<string, string> Sample =
            new Dictionary<string, string> { { "mail", "s3cret" }, { "unicode", "مرحبا ✓" } };

        private static int Main()
        {
            var tests = new Dictionary<string, Action>
            {
                { "round trip", RoundTrip },
                { "wrong password is rejected", WrongPassword },
                { "every modified region is detected", Tampering },
                { "truncated and foreign files are rejected", BadFiles },
                { "no plaintext reaches the file", NoPlaintext },
                { "equal input encrypts differently", FreshRandomness },
                { "save replaces an existing file", SaveReplaces },
                { "generated passwords", Generator },
            };
            int failed = 0;
            foreach (var test in tests)
            {
                try
                {
                    test.Value();
                    Console.WriteLine("ok    " + test.Key);
                }
                catch (Exception error)
                {
                    failed++;
                    Console.WriteLine("FAIL  " + test.Key + ": " + error.Message);
                }
            }
            Console.WriteLine("{0} passed, {1} failed", tests.Count - failed, failed);
            return failed == 0 ? 0 : 1;
        }

        private static byte[] Seal() { return Vault.Seal(Sample, Password, Iterations); }

        private static void RoundTrip()
        {
            var opened = Vault.Open(Seal(), Password);
            Check(opened.Count == Sample.Count && Sample.All(p => opened[p.Key] == p.Value), "contents differ");
        }

        private static void WrongPassword()
        {
            ExpectVaultException(Seal(), Password + "!");
        }

        private static void Tampering()
        {
            byte[] vault = Seal();
            // Salt, IV, ciphertext and tag.
            foreach (int offset in new[] { 8, 24, 40, vault.Length - 1 })
            {
                var copy = (byte[])vault.Clone();
                copy[offset] ^= 1;
                ExpectVaultException(copy, Password);
            }
        }

        private static void BadFiles()
        {
            ExpectVaultException(new byte[0], Password);
            ExpectVaultException(new byte[500], Password);
            ExpectVaultException(Seal().Take(60).ToArray(), Password);
            byte[] hugeCount = Seal();
            BitConverter.GetBytes(int.MaxValue).CopyTo(hugeCount, 4);
            ExpectVaultException(hugeCount, Password);
        }

        private static void NoPlaintext()
        {
            string raw = Encoding.UTF8.GetString(Seal());
            Check(!raw.Contains("mail") && !raw.Contains("s3cret"), "found plaintext");
        }

        private static void FreshRandomness()
        {
            Check(!Seal().SequenceEqual(Seal()), "output repeated");
        }

        private static void SaveReplaces()
        {
            string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            try
            {
                Vault.Save(path, new byte[] { 1 });
                Vault.Save(path, new byte[] { 2, 3 });
                Check(File.ReadAllBytes(path).SequenceEqual(new byte[] { 2, 3 }), "wrong contents");
                Check(!File.Exists(path + ".tmp"), "temporary file left behind");
            }
            finally
            {
                File.Delete(path);
            }
        }

        private static void Generator()
        {
            string first = PasswordGenerator.Generate(40);
            Check(first.Length == 40 && first.All(c => PasswordGenerator.Alphabet.IndexOf(c) >= 0), "bad password");
            Check(first != PasswordGenerator.Generate(40), "password repeated");
        }

        private static void ExpectVaultException(byte[] data, string password)
        {
            try { Vault.Open(data, password); }
            catch (VaultException) { return; }
            throw new Exception("expected a VaultException");
        }

        private static void Check(bool condition, string message)
        {
            if (!condition) throw new Exception(message);
        }
    }
}
