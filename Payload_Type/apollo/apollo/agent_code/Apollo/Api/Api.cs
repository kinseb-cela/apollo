using ApolloInterop.Interfaces;
using System;
using ApolloInterop.Classes;
using PlaintextCryptography;
using PSKCryptography;
using ApolloInterop.Serializers;
using ApolloInterop.Classes.Api;
using SimpleResolver;
namespace Apollo.Api
{
    public class Api : IApi
    {
        private readonly IWin32ApiResolver win32ApiResolver1;
        public Api()
        {
            win32ApiResolver1 = new GetProcResolver();
        }
        

        public string NewUUID()
        {
            return NewUUID1();
        }

        public RSAKeyGenerator NewRSAKeyPair(int szKey)
        {
            return NewRSAKeyPair2(szKey);
        }

        public ICryptographySerializer NewEncryptedJsonSerializer(string uuid, Type cryptoType, string key = "")
        {
            return NewEncryptedJsonSerializer3(uuid, cryptoType, key);
        }

        public T GetLibraryFunction<T>(Library library, string functionName, bool canLoadFromDisk = true, bool resolveForwards = true) where T : Delegate
        {
            return GetLibraryFunction1<T>(library, functionName, canLoadFromDisk, resolveForwards);
        }

        public T GetLibraryFunction<T>(Library library, short ordinal, bool canLoadFromDisk = true, bool resolveForwards = true) where T : Delegate
        {
            return GetLibraryFunction2<T>(library, ordinal, canLoadFromDisk, resolveForwards);
        }

        public T GetLibraryFunction<T>(Library library, string functionHash, long key, bool canLoadFromDisk = true, bool resolveForwards = true) where T : Delegate
        {
            return GetLibraryFunction3<T>(library, functionHash, key, canLoadFromDisk, resolveForwards);
        }

        private string NewUUID1()
        {
            return Guid.NewGuid().ToString();
        }

        private RSAKeyGenerator NewRSAKeyPair2(int keySize)
        {
            return new Cryptography.RSA.RSAKeyPair(keySize);
        }

        private ICryptographySerializer NewEncryptedJsonSerializer3(string agentUuid, Type cryptoType, string key)
        {
            string workingKey = key;
            if (string.IsNullOrEmpty(workingKey))
            {
                Cryptography.RSA.RSAKeyPair generatedKeys = new Cryptography.RSA.RSAKeyPair(4096);
                workingKey = generatedKeys.PrivateKey;
            }

            EncryptedJsonSerializer serializer;

            if (cryptoType == typeof(PlaintextCryptographyProvider))
            {
                PlaintextCryptographyProvider plaintextProvider = new PlaintextCryptographyProvider(agentUuid, workingKey);
                serializer = new EncryptedJsonSerializer(plaintextProvider);
            }
            else if (cryptoType == typeof(PSKCryptographyProvider))
            {
                PSKCryptographyProvider pskProvider = new PSKCryptographyProvider(agentUuid, workingKey);
                serializer = new EncryptedJsonSerializer(pskProvider);
            }
            else
            {
                throw new ArgumentException($"Unsupported cryptography type: {cryptoType.Name}");
            }
            return serializer;
        }

        private T GetLibraryFunction1<T>(Library library, string functionName, bool canLoadFromDisk, bool resolveForwards) where T : Delegate
        {
            return win32ApiResolver1.GetLibraryFunction<T>(library, functionName, canLoadFromDisk, resolveForwards);
        }

        private T GetLibraryFunction2<T>(Library library, short ordinal, bool canLoadFromDisk, bool resolveForwards) where T : Delegate
        {
            return win32ApiResolver1.GetLibraryFunction<T>(library, ordinal, canLoadFromDisk, resolveForwards);
        }

        private T GetLibraryFunction3<T>(Library library, string functionHash, long key, bool canLoadFromDisk, bool resolveForwards) where T : Delegate
        {
            return win32ApiResolver1.GetLibraryFunction<T>(library, functionHash, key, canLoadFromDisk, resolveForwards);
        }
    }
}
