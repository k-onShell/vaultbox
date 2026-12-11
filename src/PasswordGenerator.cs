using System;
using System.Text;

namespace VaultBox
{
    public static class PasswordGenerator
    {
        // Look-alike characters (0/O, 1/l/I) are left out.
        public const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@_";

        public static string Generate(int length)
        {
            if (length < 12 || length > 256) throw new ArgumentException("length must be between 12 and 256");
            // Rejection sampling: a plain modulo would favour some characters.
            int limit = 256 - 256 % Alphabet.Length;
            var result = new StringBuilder(length);
            while (result.Length < length)
                foreach (byte value in Vault.RandomBytes(length))
                    if (value < limit && result.Length < length) result.Append(Alphabet[value % Alphabet.Length]);
            return result.ToString();
        }
    }
}
