# Python Encrypted Chat

A desktop chat demo built with Python, Tkinter, and TCP sockets. A server relays messages between clients; private messages use RSA-OAEP to encrypt an AES key and AES-GCM to encrypt and authenticate the message.

## Features

- Tkinter client and server windows
- Direct messages by username and broadcasts to everyone connected
- Public-key lookup for direct messages
- Length-prefixed JSON messages over TCP

## Requirements

- Python 3
- [PyCryptodome](https://www.pycryptodome.org/)
- Tkinter (usually included with Python)

Install the dependency:

```bash
python -m pip install pycryptodome
```

## Run

Open a terminal in the project directory and start the server:

```bash
python server.py
```

In another terminal, start a client:

```bash
python client.py
```

Enter a username and connect to `127.0.0.1` on port `5000` to use the server on the same computer. Start additional client instances to chat between users. For clients on other computers, enter the server computer's reachable address; the server listens on all network interfaces at port `5000`, so allow that port through the firewall only on networks you trust.

Choose `all` as the recipient to broadcast, or enter a username for a direct message. The first direct message to a user requests their public key; retry after the key arrives.

## Project files

- `server.py` — TCP message relay and server GUI
- `client.py` — chat GUI, networking, and message encryption
- `keys_client/` — client key files generated at startup; these should stay local

## Security note

This is a learning/demo project, not a production-secure messenger. Usernames and public keys are not authenticated, and the connection to the server is not protected by TLS. Broadcast encryption keys are included in the relayed message, so broadcasts are not end-to-end encrypted. Do not use this app to send sensitive information.
