using System;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace WSTunnel
{
    /// <summary>
    /// Connection parameters
    /// </summary>
    public class TunnelParam
    {
        /// <summary>
        /// Parameter encryption password
        /// </summary>
        [JsonIgnore]
        public static byte[] param_key = Encoding.UTF8.GetBytes("x6nkUPpSyAVxCTWW");

#if __WSCLIENT__

        /// <summary>
        /// Server address
        /// </summary>
        [JsonIgnore]
        public static Uri server { get; set; } = null!;

        /// <summary>
        /// Host name
        /// </summary>
        [JsonIgnore]
        public IPAddress bind_host { get; set; } = IPAddress.Any;

        /// <summary>
        /// Port
        /// </summary>
        [JsonIgnore]
        public int bind_port { get; set; }

#endif

        /// <summary>
        /// Timestamp. The server validates it and closes the connection if the difference exceeds 2 minutes
        /// </summary>
        public DateTime time { get; set; }

        /// <summary>
        /// Target host name
        /// </summary>
        public string host { get; set; } = null!;

        /// <summary>
        /// Target port
        /// </summary>
        public int port { get; set; }

        /// <summary>
        /// Randomly generated key
        /// </summary>
        public string key { get; set; } = null!;

        private Aes aes = null!;
        private ICryptoTransform decryptor = null!;
        private ICryptoTransform encryptor = null!;

        public string ToAccessToken()
        {
            var json = System.Text.Json.JsonSerializer.Serialize(this);
            var bytes = Encoding.UTF8.GetBytes(json);
            using var aes = Aes.Create();
            aes.Key = param_key;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;
            using var cTransform = aes.CreateEncryptor();
            var bytes2 = cTransform.TransformFinalBlock(bytes, 0, bytes.Length);
            return $"Bearer {Convert.ToBase64String(bytes2)}";
        }

        private const string key_chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
        private static Random rnd = new Random();

        /// <summary>
        /// Generates a random encryption key
        /// </summary>
        /// <returns></returns>
        public static string GetRandomKey()
        {
            int len = key_chars.Length;
            lock (rnd)
                return new string(Enumerable.Range(0, 16).Select(o => key_chars[rnd.Next(len)]).ToArray());
        }

        public static TunnelParam? ParseAccessToken(string access_token)
        {
            if (string.IsNullOrWhiteSpace(access_token))
                return null;

            var bytes = Convert.FromBase64String(access_token.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Last());
            using var aes = Aes.Create();
            aes.Key = param_key;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;
            using var decryptor = aes.CreateDecryptor();
            var bytes2 = decryptor.TransformFinalBlock(bytes, 0, bytes.Length);
            var json = Encoding.UTF8.GetString(bytes2);
            return JsonSerializer.Deserialize<TunnelParam>(json);
        }

        /// <summary>
        /// Initializes the encryption service
        /// </summary>
        public void InitializeEncryptionService()
        {
            aes = Aes.Create();
            aes.Key = Encoding.UTF8.GetBytes(key);
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;
            decryptor = aes.CreateDecryptor();
            encryptor = aes.CreateEncryptor();
        }

        /// <summary>
        /// Disposes of the encryption service
        /// </summary>
        public void DestroyEncryptionService()
        {
            decryptor?.Dispose();
            encryptor?.Dispose();
            aes?.Dispose();
        }

        /// <summary>
        /// Encrypts data
        /// </summary>
        /// <param name="inputBuffer"></param>
        /// <param name="inputOffset"></param>
        /// <param name="inputCount"></param>
        /// <returns></returns>
        public byte[]? Encrypt(byte[] inputBuffer, int inputOffset, int inputCount)
            => encryptor?.TransformFinalBlock(inputBuffer, inputOffset, inputCount);

        /// <summary>
        /// Decrypts data
        /// </summary>
        /// <param name="inputBuffer"></param>
        /// <param name="inputOffset"></param>
        /// <param name="inputCount"></param>
        /// <returns></returns>
        public byte[]? Decrypt(byte[] inputBuffer, int inputOffset, int inputCount)
            => decryptor?.TransformFinalBlock(inputBuffer, inputOffset, inputCount);
    }
}