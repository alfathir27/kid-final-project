import requests
import ecdsa
import binascii
import os
import tempfile
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, ec, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend

BASE_URL = "http://localhost:9000"
KEYS_DIR = "punkhazard-keys" # Untuk public key server

class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    RESET = "\033[0m"

def print_step(msg):
    print(f"\n{Colors.BLUE}[STEP] {msg}{Colors.RESET}")

def print_result(msg, success):
    status = f"{Colors.GREEN}SUKSES{Colors.RESET}" if success else f"{Colors.RED}GAGAL{Colors.RESET}"
    print(f"-> {msg}: {status}")

# 1. KEY GENERATION HELPERS
def gen_secp256k1():
    sk = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)
    vk = sk.get_verifying_key()
    return sk, vk.to_pem()

def gen_ed25519():
    sk = ed25519.Ed25519PrivateKey.generate()
    pk = sk.public_key()
    return sk, pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def gen_rsa():
    sk = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pk = sk.public_key()
    return sk, pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def gen_p256():
    sk = ec.generate_private_key(ec.SECP256R1(), default_backend())
    pk = sk.public_key()
    return sk, pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

def gen_p384():
    sk = ec.generate_private_key(ec.SECP384R1(), default_backend())
    pk = sk.public_key()
    return sk, pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

# MAIN SIMULATION
def run_simulation():
    print(f"{Colors.YELLOW}=== PUNK RECORDS CLIENT SIMULATION STARTED ==={Colors.RESET}")
    
    # Data user simulasi
    users = {
        "Dr. Vegapunk (RSA)": {"type": "rsa", "gen": gen_rsa},
        "Shaka (SECP256K1)": {"type": "secp256k1", "gen": gen_secp256k1},
        "Lilith (ED25519)": {"type": "ed25519", "gen": gen_ed25519},
        "Edison (P-256)": {"type": "p256", "gen": gen_p256},
        "Pythagoras (P-384)": {"type": "p384", "gen": gen_p384},
    }

    # 1. REGISTRASI SEMUA USER
    print_step("1. Pendaftaran Peneliti ke Punk Records (Store Public Key)")
    
    for name, data in users.items():
        sk, pk_pem = data["gen"]()
        data["sk"] = sk # Simpan private key di memori client
        
        # Simpan ke file temp untuk upload
        with tempfile.NamedTemporaryFile(mode='wb', suffix='.pem', delete=False) as f:
            f.write(pk_pem)
            temp_path = f.name
            
        try:
            with open(temp_path, 'rb') as f:
                res = requests.post(
                    f"{BASE_URL}/store",
                    data={"username": name},
                    files={"key_file": f}
                )
            
            if res.status_code == 200:
                resp_json = res.json()
                data["token"] = resp_json["access_token"] # Simpan token
                print_result(f"Registrasi {name}", True)
                print(f"Token: {data['token'][:10]}... Algo: {resp_json['algorithm_detected']}")
            else:
                print_result(f"Registrasi {name}", False)
                print(f"Error: {res.text}")
                
        except Exception as e:
            print_result(f"Registrasi {name}", False)
            print(f"Exception: {e}")
        finally:
            os.unlink(temp_path)

    # 2. DIGITAL SIGNATURE PDF (Server Side Signing)
    print_step("2. Penandatanganan Dokumen PDF di Server")
    
    pdf_content = b"%PDF-1.4 DUMMY DOCUMENT FOR PUNK RECORDS"
    
    for name, data in users.items():
        algo_param = data["type"] # algo parameter for API
        if "token" not in data: continue
        
        try:
            # Upload & Sign
            with tempfile.NamedTemporaryFile(mode='wb', suffix='.pdf', delete=False) as f:
                f.write(pdf_content)
                pdf_path = f.name
                
            with open(pdf_path, 'rb') as f:
                res = requests.post(
                    f"{BASE_URL}/upload-pdf",
                    data={"algorithm": algo_param},
                    files={"file": f},
                    headers={"Authorization": f"Bearer {data['token']}"}
                )
            os.unlink(pdf_path)
            
            if res.status_code == 200:
                sig_json = res.json()
                data["last_pdf_sig"] = sig_json["signature_hex"]
                print_result(f"{name} sign PDF ({algo_param})", True)
                
                # Langsung Verifikasi
                with tempfile.NamedTemporaryFile(mode='wb', suffix='.pdf', delete=False) as f:
                    f.write(pdf_content)
                    verify_path = f.name
                
                with open(verify_path, 'rb') as f:
                   res_verify = requests.post(
                       f"{BASE_URL}/verify-pdf",
                       data={"algorithm": algo_param, "signature_hex": sig_json["signature_hex"]},
                       files={"file": f}
                   )
                os.unlink(verify_path)
                
                is_valid = res_verify.json().get("status") == "Valid"
                print_result(f"Verifikasi PDF {name}", is_valid)
                
            else:
                print_result(f"{name} sign PDF", False)
                print(f"Error: {res.text}")

        except Exception as e:
            print_result(f"Test PDF {name}", False)
            print(f"Exception: {e}")

    # 3. VERIFIKASI PESAN (/verify) - Client Side Signing
    print_step("3. Verifikasi Tanda Tangan Pesan (Client Sign -> Server Verify)")
    
    test_message = "Ini adalah pesan uji coba untuk verifikasi."
    
    for name, data in users.items():
        algo_type = data["type"]
        if "token" not in data: continue
        
        try:
            sk = data["sk"]
            
            # Sign message berdasarkan tipe algoritma
            if algo_type == "secp256k1":
                sig = sk.sign(test_message.encode("utf-8"))
                sig_hex = binascii.hexlify(sig).decode("utf-8")
                
            elif algo_type == "ed25519":
                sig = sk.sign(test_message.encode("utf-8"))
                sig_hex = binascii.hexlify(sig).decode("utf-8")
                
            elif algo_type == "rsa":
                sig = sk.sign(
                    test_message.encode("utf-8"),
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    hashes.SHA256()
                )
                sig_hex = binascii.hexlify(sig).decode("utf-8")
                
            elif algo_type == "p256" or algo_type == "p384":
                sig = sk.sign(
                    test_message.encode("utf-8"),
                    ec.ECDSA(hashes.SHA256())
                )
                sig_hex = binascii.hexlify(sig).decode("utf-8")
            
            # Kirim ke /verify
            res = requests.post(
                f"{BASE_URL}/verify",
                data={
                    "message": test_message,
                    "signature_hex": sig_hex
                },
                headers={"Authorization": f"Bearer {data['token']}"}
            )
            
            if res.status_code == 200:
                result = res.json()
                is_valid = result.get("status") == "Sukses"
                print_result(f"Verify {name} ({algo_type})", is_valid)
            else:
                print_result(f"Verify {name} ({algo_type})", False)
                print(f"Error: {res.text}")
                
        except Exception as e:
            print_result(f"Verify {name} ({algo_type})", False)
            print(f"Exception: {e}")

    # 4. KIRIM PESAN AMAN (Client Side Signing & Relay)
    print_step("4. Pertukaran Pesan Aman (Client Sign -> Server Relay)")
    
    sender = users["Dr. Vegapunk (RSA)"]
    receiver_name = "Shaka (SECP256K1)"
    message = "Data penelitian Seraphim telah diamankan."
    
    # Tanda tangan pesan (Client Side) - RSA
    try:
        sk = sender["sk"]
        signature = sk.sign(
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        sig_hex = binascii.hexlify(signature).decode('utf-8')
        
        # Verify dulu
        print(f"[Client] Vegapunk menandatangani pesan: '{message}'")
        
        # Kirim Relay
        res = requests.post(
            f"{BASE_URL}/relay",
            data={
                "receiver": receiver_name,
                "message": message,
                "signature_hex": sig_hex
            },
            headers={"Authorization": f"Bearer {sender['token']}"}
        )
        
        print_result("Kirim Pesan Relay (RSA)", res.status_code == 200 and res.json().get("status") == "Terkirim")
        
    except Exception as e:
        print_result("Kirim Pesan Relay", False)
        print(f"Exception: {e}")

    # 5. CEK INBOX
    print_step("5. Pengecekan Inbox Penerima")
    
    receiver = users["Shaka (SECP256K1)"]
    try:
        res = requests.get(
            f"{BASE_URL}/inbox",
            headers={"Authorization": f"Bearer {receiver['token']}"}
        )
        
        if res.status_code == 200:
            inbox = res.json()
            count = inbox["total_new_messages"]
            print_result(f"Cek Inbox Shaka. Total pesan: {count}", True)
            if count > 0:
                msg = inbox["data"][0]
                print(f"Dari: {msg['from']}")
                print(f"Pesan: {msg['content']}")
        else:
             print_result("Cek Inbox Shaka", False)
             
    except Exception as e:
         print_result("Cek Inbox", False)


if __name__ == "__main__":
    try:
        run_simulation()
    except KeyboardInterrupt:
        print("\nSimulasi dihentikan.")
    except Exception as e:
        print(f"\nError Fatal: {e}")
