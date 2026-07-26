# Project 19: Password Vault in Mojo
# Demonstrates master authentication (SHA-256) and credential encryption (XOR/Base64).

from std.python import Python, PythonObject

def get_input(prompt: String) raises -> String:
    var builtins = Python.import_module("builtins")
    return String(py=builtins.input(prompt))

def parse_int(s: String) raises -> Int:
    var builtins = Python.import_module("builtins")
    return Int(py=builtins.int(s))

def sha256_hash(s: String) raises -> String:
    var hashlib = Python.import_module("hashlib")
    var py_str = PythonObject(s)
    return String(py=hashlib.sha256(py_str.encode("utf-8")).hexdigest())

def encrypt_password(plain_text: String, master_pwd: String) raises -> String:
    var base64 = Python.import_module("base64")
    var hashlib = Python.import_module("hashlib")
    
    var py_master = PythonObject(master_pwd)
    var py_plain = PythonObject(plain_text)
    
    var key = hashlib.sha256(py_master.encode("utf-8")).digest()
    var plain_bytes = py_plain.encode("utf-8")
    
    var encrypted_bytes = Python.evaluate("bytearray()")
    var key_len = len(key)
    for i in range(len(plain_bytes)):
        var val = plain_bytes[i] ^ key[i % key_len]
        encrypted_bytes.append(val)
        
    return String(py=base64.b64encode(encrypted_bytes).decode("utf-8"))

def decrypt_password(cipher_text: String, master_pwd: String) raises -> String:
    var base64 = Python.import_module("base64")
    var hashlib = Python.import_module("hashlib")
    
    var py_master = PythonObject(master_pwd)
    var py_cipher = PythonObject(cipher_text)
    
    var key = hashlib.sha256(py_master.encode("utf-8")).digest()
    var cipher_bytes = base64.b64decode(py_cipher.encode("utf-8"))
    
    var decrypted_bytes = Python.evaluate("bytearray()")
    var key_len = len(key)
    for i in range(len(cipher_bytes)):
        var val = cipher_bytes[i] ^ key[i % key_len]
        decrypted_bytes.append(val)
        
    return String(py=decrypted_bytes.decode("utf-8"))

def load_vault(filepath: String) raises -> PythonObject:
    var json = Python.import_module("json")
    var os = Python.import_module("os")
    
    if not Bool(py=os.path.exists(filepath)):
        return Python.dict(master_hash="", credentials=Python.list())
        
    try:
        with open(filepath, "r") as f:
            var contents = f.read()
            if contents.strip() == "":
                return Python.dict(master_hash="", credentials=Python.list())
            return json.loads(contents)
    except _:
        return Python.dict(master_hash="", credentials=Python.list())

def save_vault(filepath: String, vault: PythonObject) raises:
    var json = Python.import_module("json")
    with open(filepath, "w") as f:
        f.write(String(py=json.dumps(vault, indent=4)))

def authenticate(vault: PythonObject) raises -> String:
    var master_hash = String(py=vault["master_hash"])
    
    if master_hash == "":
        print("\n--- Setup Master Password ---")
        print("Please configure a master password. This will lock/unlock your vault.")
        while True:
            var pwd1 = String(get_input("Enter master password: ").strip())
            var pwd2 = String(get_input("Confirm master password: ").strip())
            
            if pwd1 == "":
                print("Error: Password cannot be empty.")
            elif pwd1 != pwd2:
                print("Error: Passwords do not match.")
            else:
                var hashed = sha256_hash(pwd1)
                vault["master_hash"] = hashed
                return pwd1
    else:
        print("\n--- Unlock Vault ---")
        var attempt = String(get_input("Enter master password: ").strip())
        if sha256_hash(attempt) == master_hash:
            print("Access granted.")
            return attempt
        else:
            print("Access denied. Incorrect master password.")
            return String("")

def add_credential(filepath: String, mut vault: PythonObject, master_pwd: String) raises:
    print("\n--- Add New Credential ---")
    var service = String(get_input("Enter service name (e.g. Google, GitHub): ").strip())
    if service == "":
        print("Error: Service name cannot be empty.")
        return
        
    var username = String(get_input("Enter username: ").strip())
    var plain_pwd = String(get_input("Enter password: ").strip())
    
    var encrypted_pwd = encrypt_password(plain_pwd, master_pwd)
    
    var entry = Python.dict(
        service=service,
        username=username,
        password=encrypted_pwd
    )
    
    vault["credentials"].append(entry)
    save_vault(filepath, vault)
    print("Credential added and encrypted successfully!")

def view_credentials(vault: PythonObject, master_pwd: String) raises:
    var credentials = vault["credentials"]
    var count = len(credentials)
    
    print("\n--- Saved Credentials ---")
    if count == 0:
        print("No credentials saved yet.")
        return
        
    print("Index | Service              | Username             | Password")
    print("-" * 68)
    for i in range(count):
        var c = credentials[i]
        var service = String(py=c["service"])
        var username = String(py=c["username"])
        var cipher_pwd = String(py=c["password"])
        
        # Decrypt password for viewing
        var decrypted_pwd = decrypt_password(cipher_pwd, master_pwd)
        
        var idx_str = String(i + 1)
        var padded_idx = idx_str + (" " * (5 - idx_str.byte_length()))
        
        var display_svc = service
        if service.byte_length() > 20:
            display_svc = String(service[byte=0:17]) + "..."
        var padded_svc = display_svc + (" " * (20 - display_svc.byte_length()))
        
        var display_user = username
        if username.byte_length() > 20:
            display_user = String(username[byte=0:17]) + "..."
        var padded_user = display_user + (" " * (20 - display_user.byte_length()))
        
        print(padded_idx + " | " + padded_svc + " | " + padded_user + " | " + decrypted_pwd)
    print("-" * 68)

def delete_credential(filepath: String, mut vault: PythonObject) raises:
    var credentials = vault["credentials"]
    var count = len(credentials)
    
    if count == 0:
        print("\nNo credentials to delete.")
        return
        
    print("\n--- Delete Credential ---")
    for i in range(count):
        var c = credentials[i]
        print(String(i + 1) + ". " + String(py=c["service"]) + " (User: " + String(py=c["username"]) + ")")
        
    var choice_str = String(get_input("\nEnter the index to delete: ").strip())
    try:
        var idx = parse_int(choice_str) - 1
        if idx < 0 or idx >= count:
            print("Error: Invalid index.")
        else:
            var removed = credentials.pop(idx)
            save_vault(filepath, vault)
            print("Successfully deleted credential for service: " + String(py=removed["service"]))
    except _:
        print("Error: Please enter a valid number.")

def main() raises:
    print("=== Mojo Password Vault ===")
    var filepath = String("level_2/19_password_vault/vault.json")
    var vault = load_vault(filepath)
    
    var master_pwd = authenticate(vault)
    if master_pwd == "":
        return
        
    # Save potential changes from new password setup
    save_vault(filepath, vault)
    
    while True:
        print("\n--- Menu ---")
        print("1. Add Credential")
        print("2. View Credentials")
        print("3. Delete Credential")
        print("4. Lock & Exit")
        
        var choice = String(get_input("Select an option (1-4): ").strip())
        if choice == "1":
            add_credential(filepath, vault, master_pwd)
        elif choice == "2":
            view_credentials(vault, master_pwd)
        elif choice == "3":
            delete_credential(filepath, vault)
        elif choice == "4":
            print("Vault locked. Goodbye!")
            break
        else:
            print("Invalid option. Please choose 1-4.")
