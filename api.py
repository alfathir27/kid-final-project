# File utama API yang menjadi core logic dari layanan keamanan (security service)
# Peran server dijelaskan pada soal
# TIPS: Gunakan file .txt sederhana untuk menyimpan data-data pengguna

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import os
import json
from datetime import datetime

import ecdsa #algoritma ec nya

import secrets # Untuk bikin token acak (Secure Session)
from cryptography.hazmat.primitives import serialization, hashes # Untuk baca kunci
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, ec, padding # Algoritma variasi

# Database
DB_FILE = "punk_records.json"
users_db = {} #username dan public keynya
messages_db = [] # pesan yang diterima

def load_db():
    global users_db, messages_db
    if os.path.exists(DB_FILE):
        try:
            with open(DB_FILE, "r") as f:
                data = json.load(f)
                users_db = data.get("users", {})
                messages_db = data.get("messages", [])
                print(f"[SYSTEM] Database dimuat. Total Users: {len(users_db)}")
        except Exception as e:
            print(f"[SYSTEM] Gagal load database: {e}")

def save_db():
    data = {
        "users": users_db,
        "messages": messages_db
    }
    try:
        with open(DB_FILE, "w") as f:
            json.dump(data, f, indent=4)
    except Exception as e:
        print(f"[SYSTEM] Gagal menyimpan database: {e}")

def get_user_by_token(token: str):
    """Cari username berdasarkan token yang diberikan."""
    for username, data in users_db.items():
        if data.get("token") == token:
            return username, data
    return None, None

# Security scheme untuk Bearer Token
security = HTTPBearer()

# Load data saat aplikasi mulai
load_db()

app = FastAPI(title="Security Service", version="1.0.0")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Fungsi contoh untuk memeriksa apakah layanan berjalan dengan baik (health check)
@app.get("/health")
async def health_check():
    return {
        "status": "Security Service is running",
        "timestamp": datetime.now().isoformat()
    }

# Fungsi akses pada lokasi "root" atau "index"
@app.get("/")
async def get_index() -> dict:
	return {
		"message": "Hello world! Please visit http://localhost:8080/docs for API UI."
	}

# Path ke folder kunci server
KEYS_FOLDER = "punkhazard-keys"

# Fungsi untuk menandatangani PDF dengan kunci server
@app.post("/upload-pdf")
async def sign_pdf(
    file: UploadFile = File(...),
    algorithm: str = Form("secp256k1"),  # Default SECP256K1
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials
    username, user_data = get_user_by_token(token)
    if not username:
        raise HTTPException(
            status_code=401,
            detail="Token tidak valid atau user tidak ditemukan."
        )
    
    algorithm = algorithm.lower()
    valid_algos = ["secp256k1", "ed25519", "rsa", "p256", "p384"]
    if algorithm not in valid_algos:
        raise HTTPException(
            status_code=400, 
            detail=f"Algoritma harus salah satu dari: {', '.join(valid_algos)}"
        )
    
    fname = file.filename
    ctype = file.content_type
    
    try:
        contents = await file.read()
        
        if algorithm == "secp256k1":
            key_path = os.path.join(KEYS_FOLDER, "priv.pem")
            with open(key_path, "rb") as f:
                priv_key = ecdsa.SigningKey.from_pem(f.read())
            
            signature = priv_key.sign(contents)
            signature_hex = signature.hex()
            
        elif algorithm == "ed25519":
            key_path = os.path.join(KEYS_FOLDER, "priv19.pem")
            with open(key_path, "rb") as f:
                priv_key = serialization.load_pem_private_key(f.read(), password=None)
            
            signature = priv_key.sign(contents)
            signature_hex = signature.hex()

        elif algorithm == "rsa":
            key_path = os.path.join(KEYS_FOLDER, "rsa_priv.pem")
            with open(key_path, "rb") as f:
                priv_key = serialization.load_pem_private_key(f.read(), password=None)
            
            signature = priv_key.sign(
                contents,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            signature_hex = signature.hex()

        elif algorithm in ["p256", "p384"]:
            key_file = "p256_priv.pem" if algorithm == "p256" else "p384_priv.pem"
            key_path = os.path.join(KEYS_FOLDER, key_file)
            with open(key_path, "rb") as f:
                priv_key = serialization.load_pem_private_key(f.read(), password=None)
            
            signature = priv_key.sign(
                contents,
                ec.ECDSA(hashes.SHA256())
            )
            signature_hex = signature.hex()
        
        print(f"\n[DEBUG SIGN-PDF] File '{fname}' ditandatangani dengan {algorithm.upper()}")

    except FileNotFoundError:
        raise HTTPException(
            status_code=500, 
            detail=f"Kunci server untuk {algorithm} tidak ditemukan"
        )
    except Exception as e:
        raise HTTPException(
            status_code=500, 
            detail=str(e)
        )
    
    return {
        "status": "Sukses",
        "filename": fname,
        "content_type": ctype,
        "algorithm": algorithm.upper(),
        "signature_hex": signature_hex,
        "file_size_bytes": len(contents),
        "note": "Gunakan public key server yang sesuai untuk verifikasi."
    }

# Fungsi untuk memverifikasi PDF yang sudah ditandatangani oleh server
@app.post("/verify-pdf")
async def verify_pdf(
    file: UploadFile = File(...),
    signature_hex: str = Form(...),
    algorithm: str = Form("secp256k1")
):
    algorithm = algorithm.lower()
    valid_algos = ["secp256k1", "ed25519", "rsa", "p256", "p384"]
    if algorithm not in valid_algos:
        raise HTTPException(
            status_code=400, 
            detail=f"Algoritma harus salah satu dari: {', '.join(valid_algos)}"
        )
    
    fname = file.filename
    
    try:
        contents = await file.read()
        sig_bytes = bytes.fromhex(signature_hex)
        
        if algorithm == "secp256k1":
            key_path = os.path.join(KEYS_FOLDER, "pub.pem")
            with open(key_path, "rb") as f:
                pub_key = ecdsa.VerifyingKey.from_pem(f.read())
            
            pub_key.verify(sig_bytes, contents)
            
        elif algorithm == "ed25519":
            key_path = os.path.join(KEYS_FOLDER, "pub19.pem")
            with open(key_path, "rb") as f:
                pub_key = serialization.load_pem_public_key(f.read())
            
            pub_key.verify(sig_bytes, contents)

        elif algorithm == "rsa":
            key_path = os.path.join(KEYS_FOLDER, "rsa_pub.pem")
            with open(key_path, "rb") as f:
                pub_key = serialization.load_pem_public_key(f.read())
            
            pub_key.verify(
                sig_bytes,
                contents,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

        elif algorithm in ["p256", "p384"]:
            key_file = "p256_pub.pem" if algorithm == "p256" else "p384_pub.pem"
            key_path = os.path.join(KEYS_FOLDER, key_file)
            with open(key_path, "rb") as f:
                pub_key = serialization.load_pem_public_key(f.read())
            
            pub_key.verify(
                sig_bytes,
                contents,
                ec.ECDSA(hashes.SHA256())
            )
        
        print(f"\n[DEBUG VERIFY-PDF] File '{fname}' VALID dengan {algorithm.upper()}")
        
        return {
            "status": "Valid",
            "filename": fname,
            "algorithm": algorithm.upper(),
            "message": f"File '{fname}' TERBUKTI asli dan ditandatangani oleh server Punk Records."
        }
        
    except ecdsa.BadSignatureError:
        return {
            "status": "Invalid",
            "filename": fname,
            "algorithm": algorithm.upper(),
            "message": f"File '{fname}' TIDAK VALID. Signature tidak cocok atau file telah dimodifikasi."
        }
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=str(e)
        )
    
@app.post("/store")
async def store_pubkey(username: str = Form(...), key_file: UploadFile = File(...)):
    contents_bytes = await key_file.read()
    public_key_str = ""
    algo_type = "Unknown"

    print(f"\n[DEBUG] Menerima file untuk {username}, ukuran: {len(contents_bytes)} bytes")

    try:
        loaded_key = serialization.load_pem_public_key(contents_bytes)

        if isinstance(loaded_key, ed25519.Ed25519PublicKey):
            algo_type = "ED25519"
        elif isinstance(loaded_key, rsa.RSAPublicKey):
            algo_type = "RSA"
        elif isinstance(loaded_key, ec.EllipticCurvePublicKey):
            curve_name = loaded_key.curve.name
            if curve_name == "secp256r1":
                algo_type = "P-256"
            elif curve_name == "secp384r1":
                algo_type = "P-384"
            elif curve_name == "secp256k1":
                algo_type = "SECP256K1"
            else:
                algo_type = f"EC-{curve_name}"
        
        if algo_type != "Unknown":
            public_key_str = contents_bytes.decode("utf-8")
            print(f"[DEBUG] Sukses terdeteksi sebagai {algo_type}")
            
    except Exception as e:
        print(f"[DEBUG ERROR] Gagal load key dengan cryptography: {str(e)}")

    if algo_type == "Unknown":
        try:
            ecdsa.VerifyingKey.from_pem(contents_bytes)
            public_key_str = contents_bytes.decode("utf-8")
            algo_type = "SECP256K1"
            print("[DEBUG] Sukses terdeteksi sebagai SECP256K1")
        except Exception as e:
            print(f"[DEBUG ERROR] Gagal load sebagai SECP256K1: {str(e)}")

    if algo_type == "Unknown":
        return {
            "status": "Gagal (Integrity Check)",
            "reason": "File rusak atau format kunci tidak dikenali (Harus SECP256K1, ED25519, RSA, P-256, atau P-384)."
        }

    user_token = secrets.token_hex(16)

    users_db[username] = {
        "public_key": public_key_str,
        "algo": algo_type,
        "token": user_token
    }
    save_db()

    return {
        "status": "Sukses",
        "message": f"User '{username}' berhasil didaftarkan .",
        "algorithm_detected": algo_type,
        "access_token": user_token,
        "note": "Simpan token ini untuk transaksi selanjutnya!"
    }
    
@app.post("/verify")
async def verify(
    message: str = Form(...), 
    signature_hex: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials
    username, user_data = get_user_by_token(token)
    if not username:
        return {"status": "Gagal", "reason": "Token tidak valid atau user tidak ditemukan."}

    pub_key_str = user_data["public_key"]
    algo = user_data["algo"]
    print(f"\n[DEBUG VERIFY] User: {username}, Algo: {algo}")

    try:
        # hex to bytes
        sig_bytes = bytes.fromhex(signature_hex)
        message_bytes = message.encode("utf-8")
        valid = False

        # pengecekan  algoritma yg digunakn
        if algo == "SECP256K1":
            vk = ecdsa.VerifyingKey.from_pem(pub_key_str.encode('utf-8'))
            if vk.verify(sig_bytes, message_bytes):
                valid = True
        
        elif algo == "ED2519" or algo == "ED25519":
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(sig_bytes, message_bytes)
            valid = True

        elif algo == "RSA":
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(
                sig_bytes,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            valid = True

        elif algo in ["P-256", "P-384"]:
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(
                sig_bytes,
                message_bytes,
                ec.ECDSA(hashes.SHA256())
            )
            valid = True

        if valid:
            return {
                "status": "Sukses", 
                "message": f"Pesan '{message}' TERBUKTI asli dari {username}.",
                "security_level": "STELLA (Authenticated by Token & Signature)"
            }
    
    except ecdsa.BadSignatureError:
        return {
            "status": "Gagal", 
            "message": f"Pesan '{message}' TIDAK TERBUKTI asli dari {username}.",
            "security_level": "STELLA (Authenticated by Token & Signature)"
        }
    except Exception as e:
        return {
            "status": "Error", 
            "message": str(e),
            "security_level": "STELLA (Authenticated by Token & Signature)"
        }

@app.post("/relay")
async def relay(
    receiver: str = Form(...), 
    message: str = Form(...), 
    signature_hex: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    token = credentials.credentials
    sender, user_data = get_user_by_token(token)
    if not sender:
        return {
            "status": "Gagal",
            "reason": "Token tidak valid atau user tidak ditemukan."
        }
    
    # DATA
    pub_key_str = user_data["public_key"]
    algo = user_data["algo"]
    print(f"\n[DEBUG RELAY] Sender: {sender}, Algo: {algo}")
    
    # VERIFIKASI SIGNATURE -> INTEGRITY CHECK
    try:
        #hex to bytes
        sig_bytes = bytes.fromhex(signature_hex)
        message_bytes = message.encode("utf-8")

        if algo == "SECP256K1":
            vk = ecdsa.VerifyingKey.from_pem(pub_key_str.encode('utf-8'))
            vk.verify(sig_bytes, message_bytes)
            
        elif algo == "ED25519" or algo == "ED2519":
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(sig_bytes, message_bytes)

        elif algo == "RSA":
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(
                sig_bytes,
                message_bytes,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )

        elif algo in ["P-256", "P-384"]:
            loaded_key = serialization.load_pem_public_key(pub_key_str.encode('utf-8'))
            loaded_key.verify(
                sig_bytes,
                message_bytes,
                ec.ECDSA(hashes.SHA256())
            )
            
        else:
             return {"status": "Error", "reason": f"Algoritma {algo} tidak didukung."}

    except Exception:
        print(f"[RELAY ERROR] Signature palsu dari {sender}")
        return {"status": "Ditolak (Integrity Check)", "reason": "Tanda tangan PALSU! Pesan dibuang."}
        
    amplop = {
        "from" : sender,
        "to" : receiver,
        "content" : message,
        "signature" : signature_hex,
        "timestamp" : datetime.now().isoformat(),
        "security_level" : "STELLA (Authenticated by Token & Signature)"
    }
    
    messages_db.append(amplop)
    save_db()

    print(f"\n[DEBUG RELAY] Pesan aman dari {sender} untuk {receiver} tersimpan.")
    
    return {
        "status": "Terkirim", 
        "message": f"Pesan terverifikasi dari {sender} berhasil diamankan di server.",
        "queue_position": len(messages_db)
    }
    
@app.get("/inbox")
async def check_inbox(credentials: HTTPAuthorizationCredentials = Depends(security)):
    token = credentials.credentials
    username, user_data = get_user_by_token(token)
    if not username:
        raise HTTPException(
            status_code=401,
            detail="Token tidak valid atau user tidak ditemukan."
        )
    
    # Filter pesan dari database
    my_messages = [msg for msg in messages_db if msg["to"] == username]
            
    return {
        "owner": username,
        "total_new_messages": len(my_messages),
        "data": my_messages
    }