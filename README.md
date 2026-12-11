# VaultBox

An encrypted command-line password vault written in C#. It builds with the
compiler that ships with Windows, so no SDK is needed.

## Usage

Requires Windows with .NET Framework 4.7.2 or later.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
.\bin\vaultbox.exe my.vault init
.\bin\vaultbox.exe my.vault set email
.\bin\vaultbox.exe my.vault generate database 32
.\bin\vaultbox.exe my.vault get database
.\bin\vaultbox.exe my.vault list
```

Other commands: `rm <name>` and `passwd`. Passwords are typed at a hidden prompt
or piped in. They are never accepted as arguments, which other processes could see.

## Cryptography

| Step | Choice |
| --- | --- |
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt |
| Encryption | AES-256-CBC with a random IV |
| Authentication | HMAC-SHA256 over the whole file (encrypt-then-MAC) |

Separate keys are used for encryption and authentication. The tag is compared
in constant time and checked before anything is decrypted. All primitives come
from the .NET libraries, and a fresh salt and IV are used on every save.

File layout: `magic(4) | iterations(4) | salt(16) | iv(16) | ciphertext | hmac(32)`

## Limitations

- This is a learning project that has not been audited. Use an established
  password manager for important secrets.
- .NET strings cannot be wiped, so secrets may stay in memory until exit
- There is no recovery if the vault password is lost
- Two processes writing to one vault at the same time can lose an update

## Tests

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Test
```

The tests cover tampering, truncated files, wrong passwords and file replacement.

## License

MIT
