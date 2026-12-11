using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VaultBox
{
    /// <summary>The password is wrong, or the file was modified or damaged.</summary>
    public sealed class VaultException : Exception
    {
        public VaultException(string message) : base(message) { }
    }

    /// <summary>
    /// Encrypts a set of named secrets with a password.
    ///
    /// Layout: magic(4) | iterations(4) | salt(16) | iv(16) | ciphertext | hmac(32)
    /// Scheme: PBKDF2-SHA256, then AES-256-CBC, then HMAC-SHA256 over everything
    /// before the tag (encrypt-then-MAC). The tag is verified before decrypting.
    /// </summary>
    public static class Vault
    {
        public const int DefaultIterations = 600000;
        private const int MinIterations = 100000;
        // The count is read before authentication, so it is capped to stop a
        // crafted file from hanging the program.
        private const int MaxIterations = 10000000;
        private const int SaltSize = 16, IvSize = 16, KeySize = 32, TagSize = 32;
        private const int HeaderSize = 4 + 4 + SaltSize + IvSize;
        private static readonly byte[] Magic = { (byte)'V', (byte)'B', (byte)'X', (byte)'1' };

        public static byte[] Seal(IDictionary<string, string> secrets, string password, int iterations = DefaultIterations)
        {
            if (string.IsNullOrEmpty(password)) throw new ArgumentException("password must not be empty");
            if (iterations < MinIterations || iterations > MaxIterations) throw new ArgumentOutOfRangeException("iterations");

            byte[] salt = RandomBytes(SaltSize), iv = RandomBytes(IvSize);
            byte[] encryptionKey, macKey;
            DeriveKeys(password, salt, iterations, out encryptionKey, out macKey);
            byte[] plaintext = Serialize(secrets);
            try
            {
                using (var output = new MemoryStream())
                using (var writer = new BinaryWriter(output))
                using (var aes = CreateAes(encryptionKey, iv))
                using (var encryptor = aes.CreateEncryptor())
                using (var hmac = new HMACSHA256(macKey))
                {
                    writer.Write(Magic);
                    writer.Write(iterations);
                    writer.Write(salt);
                    writer.Write(iv);
                    writer.Write(encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length));
                    writer.Flush();
                    writer.Write(hmac.ComputeHash(output.ToArray()));
                    writer.Flush();
                    return output.ToArray();
                }
            }
            finally
            {
                Wipe(plaintext, encryptionKey, macKey);
            }
        }

        public static SortedDictionary<string, string> Open(byte[] data, string password)
        {
            if (data.Length < HeaderSize + 16 + TagSize || !StartsWithMagic(data))
                throw new VaultException("not a VaultBox file");
            int iterations = BitConverter.ToInt32(data, 4);
            if (iterations < MinIterations || iterations > MaxIterations)
                throw new VaultException("the file header is corrupt");

            byte[] salt = Slice(data, 8, SaltSize), iv = Slice(data, 8 + SaltSize, IvSize);
            byte[] tag = Slice(data, data.Length - TagSize, TagSize);
            byte[] encryptionKey, macKey, plaintext = new byte[0];
            DeriveKeys(password, salt, iterations, out encryptionKey, out macKey);
            try
            {
                using (var hmac = new HMACSHA256(macKey))
                    if (!FixedTimeEquals(hmac.ComputeHash(data, 0, data.Length - TagSize), tag))
                        throw new VaultException("wrong password, or the vault was modified");
                using (var aes = CreateAes(encryptionKey, iv))
                using (var decryptor = aes.CreateDecryptor())
                    plaintext = decryptor.TransformFinalBlock(data, HeaderSize, data.Length - HeaderSize - TagSize);
                return Deserialize(plaintext);
            }
            finally
            {
                Wipe(plaintext, encryptionKey, macKey);
            }
        }

        /// <summary>Writes to a temporary file first, so a crash cannot destroy the vault.</summary>
        public static void Save(string path, byte[] data)
        {
            string temporary = path + ".tmp";
            using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                stream.Write(data, 0, data.Length);
                stream.Flush(true);
            }
            if (File.Exists(path)) File.Replace(temporary, path, null);
            else File.Move(temporary, path);
        }

        private static void DeriveKeys(string password, byte[] salt, int iterations, out byte[] encryptionKey, out byte[] macKey)
        {
            using (var kdf = new Rfc2898DeriveBytes(password, salt, iterations, HashAlgorithmName.SHA256))
            {
                byte[] material = kdf.GetBytes(KeySize * 2);
                encryptionKey = Slice(material, 0, KeySize);
                macKey = Slice(material, KeySize, KeySize);
                Wipe(material);
            }
        }

        private static Aes CreateAes(byte[] key, byte[] iv)
        {
            Aes aes = Aes.Create();
            aes.KeySize = 256;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;
            return aes;
        }

        private static byte[] Serialize(IDictionary<string, string> secrets)
        {
            using (var stream = new MemoryStream())
            using (var writer = new BinaryWriter(stream, Encoding.UTF8))
            {
                writer.Write(secrets.Count);
                foreach (var pair in secrets)
                {
                    writer.Write(pair.Key);
                    writer.Write(pair.Value);
                }
                writer.Flush();
                return stream.ToArray();
            }
        }

        private static SortedDictionary<string, string> Deserialize(byte[] plaintext)
        {
            var secrets = new SortedDictionary<string, string>(StringComparer.Ordinal);
            using (var reader = new BinaryReader(new MemoryStream(plaintext), Encoding.UTF8))
            {
                int count = reader.ReadInt32();
                for (int i = 0; i < count; i++)
                {
                    string name = reader.ReadString();
                    secrets[name] = reader.ReadString();
                }
            }
            return secrets;
        }

        internal static byte[] RandomBytes(int count)
        {
            var bytes = new byte[count];
            using (var random = RandomNumberGenerator.Create()) random.GetBytes(bytes);
            return bytes;
        }

        private static bool FixedTimeEquals(byte[] a, byte[] b)
        {
            int difference = a.Length ^ b.Length;
            for (int i = 0; i < a.Length && i < b.Length; i++) difference |= a[i] ^ b[i];
            return difference == 0;
        }

        private static bool StartsWithMagic(byte[] data)
        {
            for (int i = 0; i < Magic.Length; i++)
                if (data[i] != Magic[i]) return false;
            return true;
        }

        private static byte[] Slice(byte[] source, int offset, int count)
        {
            var result = new byte[count];
            Buffer.BlockCopy(source, offset, result, 0, count);
            return result;
        }

        private static void Wipe(params byte[][] buffers)
        {
            foreach (byte[] buffer in buffers) Array.Clear(buffer, 0, buffer.Length);
        }
    }
}
