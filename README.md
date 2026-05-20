# RSA Secure Communication System

A Java implementation of a secure client-server communication system using the **RSA algorithm** over TCP/IP sockets. Built as a project for the **College of Computing and Information Technology — Computer & Systems Security** course.

## Overview

This project demonstrates asymmetric encryption in practice by enabling two entities (sender and receiver) to exchange encrypted messages over a network. It supports both **single encryption** (confidentiality only) and **double encryption** (confidentiality + authentication).

## Features

- **RSA Key Pair Generation** — generates separate key pairs for sender (1024-bit) and receiver (2048-bit)
- **Single Encryption** — encrypts with the receiver's public key for confidentiality
- **Double Encryption (Bonus)** — first signs with the sender's private key, then encrypts with the receiver's public key, providing both authentication and confidentiality
- **TCP/IP Socket Communication** — sender (client) transmits ciphertext to receiver (server) over a network socket
- **Hex Output** — prints plaintext, ciphertext, and decrypted plaintext at each stage for verification

## Project Structure

```
.
├── RSAGenKey.java      # Key pair generator (run first)
├── RSADecrypt.java     # Receiver / Server (run second — listens on port 5050)
├── RSAEncrypt.java     # Sender / Client (run last — connects and sends encrypted data)
└── README.md
```

## How It Works

```
┌─────────────────────────────────────────────────────────────────┐
│                        DOUBLE ENCRYPTION                        │
│                                                                 │
│  Sender (Client)                    Receiver (Server)           │
│  ─────────────                      ────────────────            │
│  plaintext                                                      │
│     │                                                           │
│     ▼                                                           │
│  Encrypt with sender's              Decrypt with receiver's     │
│  private key (sign)                 private key                 │
│     │                                    │                      │
│     ▼                                    ▼                      │
│  Encrypt with receiver's            Decrypt with sender's       │
│  public key                         public key (verify)         │
│     │                                    │                      │
│     ▼                                    ▼                      │
│  ciphertext ──── TCP/IP Socket ────► ciphertext → plaintext     │
└─────────────────────────────────────────────────────────────────┘
```

## Prerequisites

- **Java 11** or later (uses `Path.of()`, `readNBytes()`)

## Usage

### 1. Generate Keys

```bash
javac RSAGenKey.java && java RSAGenKey
```

This creates four key files:
| File | Description |
|---|---|
| `sender_public.key` | Sender's public key (RSA 1024-bit, X.509) |
| `sender_private.key` | Sender's private key (RSA 1024-bit, PKCS#8) |
| `receiver_public.key` | Receiver's public key (RSA 2048-bit, X.509) |
| `receiver_private.key` | Receiver's private key (RSA 2048-bit, PKCS#8) |

### 2. Start the Receiver (Server)

```bash
javac RSADecrypt.java && java RSADecrypt
```

The server starts listening on **port 5050** and waits for incoming connections.

### 3. Send an Encrypted Message (Client)

In a **separate terminal**:

```bash
javac RSAEncrypt.java && java RSAEncrypt double
```

- You'll be prompted to enter a **10-character name**
- The program encrypts and sends it to the server
- Use `single` or `double` as the argument (default: `double`)

### Example Output

**Sender (Client):**
```
Mode: double
Plaintext: MostafaNas
After inner encrypt (sender's private, 128 bytes): 4A7F...
Ciphertext (256 bytes): 9C3D...
Sent ciphertext to localhost:5050
```

**Receiver (Server):**
```
Listening on port 5050...

--- Connection from /127.0.0.1 ---
Mode: double
Received ciphertext (256 bytes): 9C3D...
After outer decrypt (128 bytes): 4A7F...
Decrypted plaintext: MostafaNas
```

## Encryption Modes

| Mode | Encryption | Decryption | Security |
|---|---|---|---|
| `single` | Receiver's public key | Receiver's private key | Confidentiality |
| `double` | Sender's private key → Receiver's public key | Receiver's private key → Sender's public key | Confidentiality + Authentication |

## Technologies

- **Language:** Java
- **Cryptography:** `java.security` & `javax.crypto` (RSA/ECB/PKCS1Padding)
- **Networking:** `java.net.ServerSocket` / `java.net.Socket` (TCP/IP)
