# Project 19: Password Vault

A secure command-line password vault in Mojo that locks access with a master password hashed in SHA-256 and encrypts credential databases with a symmetric XOR-Base64 key stream.

## Key Features
- **Master Authentication:** Configures and authenticates users by comparing SHA-256 digests.
- **Symmetric Encryption:** Performs secure XOR cycles over raw character bytes against the master key, encoding with Base64.
- **Zero-Dependency Security:** Relies solely on built-in python cryptography classes (`hashlib`, `base64`) via Mojo interop.

## Usage
Run the application inside the pixi environment:
```bash
pixi run mojo level_2/19_password_vault/main.mojo
```
