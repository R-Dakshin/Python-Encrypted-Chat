# server.py
import socket
import threading
import json
import struct
import tkinter as tk
from tkinter.scrolledtext import ScrolledText
import traceback

HOST = '0.0.0.0'   # use '0.0.0.0' to listen on all interfaces
PORT = 5000

# ------------------ JSON send/recv helpers ------------------ #
def send_json(conn, obj):
    try:
        data = json.dumps(obj).encode('utf-8')
        length = struct.pack('!I', len(data))
        conn.sendall(length + data)
    except (BrokenPipeError, OSError):
        # connection is closed
        raise ConnectionError("Socket is closed")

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

# ------------------ Server Class ------------------ #
class Server:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Chat Server (Broker)")
        self.text = ScrolledText(root, height=20, state='disabled')
        self.text.pack(fill='both', expand=True)
        self.users_list = tk.Listbox(root, height=6)
        self.users_list.pack(fill='x')

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # avoid TIME_WAIT issues
        self.sock.bind((HOST, PORT))
        self.sock.listen(100)
        self.log(f"Listening on {HOST}:{PORT}")

        self.clients = {}  # username -> (conn, addr, pubkey_str)

        t = threading.Thread(target=self.accept_loop, daemon=True)
        t.start()

    def log(self, msg):
        self.text.configure(state='normal')
        self.text.insert('end', msg + '\n')
        self.text.configure(state='disabled')
        self.text.yview('end')
        print(msg)

    def accept_loop(self):
        while True:
            try:
                conn, addr = self.sock.accept()
                self.log(f"Connection from {addr}")
                t = threading.Thread(target=self.client_handler, args=(conn, addr), daemon=True)
                t.start()
            except Exception as e:
                self.log("Accept error: " + str(e))
                traceback.print_exc()

    def client_handler(self, conn, addr):
        username = None
        try:
            while True:
                msg = recv_json(conn)
                if msg is None:
                    break
                typ = msg.get('type')

                if typ == 'register':
                    username = msg['username']
                    pubkey = msg['pubkey']
                    self.clients[username] = (conn, addr, pubkey)
                    self.update_users()
                    self.log(f"Registered user: {username} from {addr}")
                    send_json(conn, {"type": "register_ack", "status": "ok"})

                elif typ == 'message':
                    to = msg.get('to')
                    if to == "all":
                        self.log(f"Broadcast from {msg.get('from')}")
                        for user, (c, a, pk) in list(self.clients.items()):
                            if c is not conn:
                                try:
                                    send_json(c, msg)
                                except Exception:
                                    self.log(f"Failed to send to {user}")
                                    self.cleanup_client(user)
                    else:
                        entry = self.clients.get(to)
                        if entry:
                            c, a, pk = entry
                            try:
                                send_json(c, msg)
                                self.log(f"Forwarded message {msg.get('from')} -> {to}")
                            except Exception as e:
                                self.log(f"Error forwarding to {to}: {e}")
                                self.cleanup_client(to)
                        else:
                            self.log(f"User {to} not connected. Dropped message from {msg.get('from')}")
                            send_json(conn, {"type": "error", "error": "recipient_offline"})

                elif typ == 'get_pubkey':
                    requested = msg.get('username')
                    entry = self.clients.get(requested)
                    if entry:
                        send_json(conn, {"type": "pubkey_response", "username": requested, "pubkey": entry[2]})
                    else:
                        send_json(conn, {"type": "pubkey_response", "username": requested, "pubkey": None})

                else:
                    self.log("Unknown message type: " + str(typ))

        except ConnectionError:
            self.log(f"Connection lost: {addr}")
        except Exception as e:
            self.log("Handler error: " + str(e))
            traceback.print_exc()
        finally:
            if username:
                self.cleanup_client(username)
            try:
                conn.close()
            except:
                pass

    def cleanup_client(self, username):
        """Remove disconnected client safely"""
        if username in self.clients:
            try:
                self.clients[username][0].close()
            except:
                pass
            del self.clients[username]
            self.update_users()
            self.log(f"User {username} removed/disconnected")

    def update_users(self):
        self.users_list.delete(0, 'end')
        for u in sorted(self.clients.keys()):
            self.users_list.insert('end', u)

# ------------------ Main ------------------ #
if __name__ == "__main__":
    root = tk.Tk()
    server = Server(root)
    root.mainloop()
