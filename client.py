# client.py (corrected, single reader model)
import socket
import threading
import json
import struct
import tkinter as tk
from tkinter.scrolledtext import ScrolledText
import queue
import time
import uuid
import base64
import os
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes

# ------------------ length-prefixed JSON helpers ------------------ #
def send_json(conn, obj):
    try:
        data = json.dumps(obj).encode('utf-8')
        length = struct.pack('!I', len(data))
        conn.sendall(length + data)
    except (BrokenPipeError, OSError):
        raise ConnectionError("Socket is closed or broken")

def recv_json(conn):
    header = conn.recv(4)
    if not header:
        return None
    length = struct.unpack('!I', header)[0]
    data = b''
    while len(data) < length:
        more = conn.recv(length - len(data))
        if not more:
            raise ConnectionError("Incomplete message")
        data += more
    return json.loads(data.decode('utf-8'))

# ------------------ Crypto helpers ------------------ #
def gen_rsa(bits=2048):
    key = RSA.generate(bits)
    priv = key.export_key()
    pub = key.publickey().export_key()
    return priv, pub

def rsa_encrypt(pub_pem_bytes, plaintext_bytes):
    pub = RSA.import_key(pub_pem_bytes)
    cipher = PKCS1_OAEP.new(pub)
    return cipher.encrypt(plaintext_bytes)

def rsa_decrypt(priv_pem_bytes, ciphertext_bytes):
    priv = RSA.import_key(priv_pem_bytes)
    cipher = PKCS1_OAEP.new(priv)
    return cipher.decrypt(ciphertext_bytes)

def aes_gcm_encrypt(key, plaintext, aad=b""):
    iv = get_random_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return iv, ct, tag

def aes_gcm_decrypt(key, iv, ct, tag, aad=b""):
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ct, tag)

def b64(x: bytes) -> str:
    return base64.b64encode(x).decode('utf-8')

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode('utf-8'))

# ------------------ Client class ------------------ #
class Client:
    def __init__(self, root):
        self.root = root
        root.title("Secure Chat Client")

        # top frame
        self.frame_top = tk.Frame(root)
        tk.Label(self.frame_top, text="Username:").grid(row=0, column=0)
        self.username_var = tk.StringVar()
        tk.Entry(self.frame_top, textvariable=self.username_var).grid(row=0, column=1)

        tk.Label(self.frame_top, text="Server Host:").grid(row=1, column=0)
        self.host_var = tk.StringVar(value="127.0.0.1")
        tk.Entry(self.frame_top, textvariable=self.host_var).grid(row=1, column=1)

        tk.Label(self.frame_top, text="Port:").grid(row=2, column=0)
        self.port_var = tk.IntVar(value=5000)
        tk.Entry(self.frame_top, textvariable=self.port_var).grid(row=2, column=1)

        self.connect_btn = tk.Button(self.frame_top, text="Connect", command=self.connect_to_server)
        self.connect_btn.grid(row=3, column=0, columnspan=2, sticky='we')
        self.frame_top.pack(fill='x')

        # chat area
        self.text = ScrolledText(root, height=18, state='disabled')
        self.text.pack(fill='both', expand=True)

        # bottom frame
        bottom = tk.Frame(root)
        tk.Label(bottom, text="To (username or 'all')").grid(row=0, column=0)
        self.to_var = tk.StringVar(value='all')
        tk.Entry(bottom, textvariable=self.to_var, width=20).grid(row=0, column=1)
        self.msg_var = tk.StringVar()
        tk.Entry(bottom, textvariable=self.msg_var, width=60).grid(row=0, column=2)
        tk.Button(bottom, text="Send", command=self.on_send).grid(row=0, column=3)
        bottom.pack(fill='x')

        # networking state
        self.sock = None
        self.running = False
        self.recv_thread = None
        self.incoming_q = queue.Queue()

        # pubkey cache {username: pubkey_pem}
        self.pubkeys = {}

        # generate RSA keypair
        self.priv_pem, self.pub_pem = gen_rsa(2048)
        os.makedirs("keys_client", exist_ok=True)
        open("keys_client/priv.pem", "wb").write(self.priv_pem)
        open("keys_client/pub.pem", "wb").write(self.pub_pem)

        # poll queue
        self.root.after(100, self.poll_incoming)

    def log(self, msg):
        self.text.configure(state='normal')
        self.text.insert('end', msg + '\n')
        self.text.configure(state='disabled')
        self.text.yview('end')
        print(msg)

    def connect_to_server(self):
        if self.sock:
            self.log("Already connected.")
            return
        host = self.host_var.get()
        port = int(self.port_var.get())
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((host, port))
            username = self.username_var.get().strip()
            if not username:
                self.log("Enter username before connecting.")
                self.sock.close()
                self.sock = None
                return
            reg = {"type": "register", "username": username, "pubkey": self.pub_pem.decode('utf-8')}
            send_json(self.sock, reg)

            # wait for ack
            self.sock.settimeout(5.0)
            resp = recv_json(self.sock)
            if not resp or resp.get('type') != 'register_ack':
                self.log("Registration failed.")
                self.sock.close()
                self.sock = None
                return
            self.sock.settimeout(None)

            self.running = True
            self.recv_thread = threading.Thread(target=self.recv_loop, daemon=True)
            self.recv_thread.start()
            self.log(f"Connected as {username}")
        except Exception as e:
            self.log("Connect error: " + str(e))
            if self.sock:
                self.sock.close()
                self.sock = None

    def recv_loop(self):
        try:
            while self.running and self.sock:
                msg = recv_json(self.sock)
                if msg is None:
                    self.incoming_q.put("Server closed connection.")
                    break
                typ = msg.get('type')
                if typ == 'message':
                    try:
                        payload = msg['payload']
                        enc_key = ub64(payload['enc_key'])
                        iv = ub64(payload['iv'])
                        ct = ub64(payload['ciphertext'])
                        tag = ub64(payload['tag'])
                        aad = f"from:{msg.get('from')}".encode('utf-8')
                        aes_key = rsa_decrypt(self.priv_pem, enc_key)
                        plaintext = aes_gcm_decrypt(aes_key, iv, ct, tag, aad=aad)
                        pretty = f"[{time.strftime('%H:%M:%S')}] {msg['from']} -> {msg['to']}: {plaintext.decode()}"
                        self.incoming_q.put(pretty)
                    except Exception as e:
                        self.incoming_q.put(f"Decrypt error: {e}")
                elif typ == 'pubkey_response':
                    user = msg.get('username')
                    pk = msg.get('pubkey')
                    if pk:
                        self.pubkeys[user] = pk
                        self.incoming_q.put(f"Pubkey response for {user}: FOUND")
                    else:
                        self.incoming_q.put(f"Pubkey response for {user}: NOT FOUND")
                elif typ == 'error':
                    self.incoming_q.put("Server error: " + str(msg.get('error')))
        except Exception as e:
            self.incoming_q.put("Recv loop error: " + str(e))
        finally:
            self.running = False
            if self.sock:
                self.sock.close()
                self.sock = None

    def poll_incoming(self):
        while not self.incoming_q.empty():
            self.log(self.incoming_q.get_nowait())
        self.root.after(100, self.poll_incoming)

    def on_send(self):
        to = self.to_var.get().strip()
        msg_text = self.msg_var.get().strip()
        if not to or not msg_text:
            self.log("Fill recipient and message.")
            return
        if not self.sock:
            self.log("Not connected.")
            return
        try:
            if to == "all":
                self.log("Broadcast (not end-to-end secure).")
                aes_key = get_random_bytes(32)
                aad = f"from:{self.username_var.get()}".encode()
                iv, ct, tag = aes_gcm_encrypt(aes_key, msg_text.encode(), aad=aad)
                payload = {
                    "enc_key": b64(aes_key),
                    "iv": b64(iv),
                    "ciphertext": b64(ct),
                    "tag": b64(tag),
                    "msg_id": str(uuid.uuid4())
                }
                msg_obj = {"type": "message", "from": self.username_var.get(), "to": "all",
                           "timestamp": int(time.time()), "payload": payload}
                send_json(self.sock, msg_obj)
                self.log(f"You -> all: {msg_text}")
                self.msg_var.set("")
                return

            # private message
            if to not in self.pubkeys:
                # request pubkey and ask user to retry
                send_json(self.sock, {"type": "get_pubkey", "username": to})
                self.log(f"Requested pubkey for {to}. Retry after it arrives.")
                return

            recipient_pub = self.pubkeys[to].encode('utf-8')
            aes_key = get_random_bytes(32)
            enc_key = rsa_encrypt(recipient_pub, aes_key)
            aad = f"from:{self.username_var.get()}".encode()
            iv, ct, tag = aes_gcm_encrypt(aes_key, msg_text.encode(), aad=aad)
            payload = {
                "enc_key": b64(enc_key),
                "iv": b64(iv),
                "ciphertext": b64(ct),
                "tag": b64(tag),
                "msg_id": str(uuid.uuid4())
            }
            msg_obj = {"type": "message", "from": self.username_var.get(), "to": to,
                       "timestamp": int(time.time()), "payload": payload}
            send_json(self.sock, msg_obj)
            self.log(f"You -> {to}: {msg_text}")
            self.msg_var.set("")
        except Exception as e:
            self.log("Send error: " + str(e))

# ------------------ run GUI ------------------ #
if __name__ == "__main__":
    root = tk.Tk()
    Client(root)
    root.mainloop()
