# End-to-End Encrypted Chat App

The backend for a mobile chat application where messages are encrypted on the sender's
device and can only be decrypted by the recipient. The server relays and stores
ciphertext only. Built for my cryptography course at Strathmore University.

**Live demo:** https://end-to-end-encrypted-chat-app.vercel.app
**Android client:** https://github.com/Jimmy-szn/Chat-UI-Compose 


## What it does

- Generates a key pair for each user in the mobile app 
- Verifies other users' public keys using a certificate authority (CA) so the
  server cannot silently substitute a key
- Encrypts each message 
- Rejects tampered messages 

## How it works

1. **Registration:** the client generates a private key. The public key is signed
   by the CA, which produces a certificate.
2. **Key verification:** before messaging, the client checks the other user's
   certificate against the CA's public key.
3. **Key agreement:** the two clients derive a shared secret.
4. **Messaging:** each message is encrypted  and sent
   through the server, which stores only ciphertext [and metadata, see below].


## Threat model

**Protected against**
- A server operator or database reader seeing message contents
- Message tampering in transit
- Key substitution by the server 

**Not protected against**
- Metadata: the server can see who talks to whom and when
- A compromised device or browser
- A compromised CA key [see the note below]
- Replay Attacks

## Project structure

| Path | Purpose |
|------|---------|
| `server.js`, `api/` | Server and API routes (relays ciphertext) |
| `ca.js` | Certificate authority logic |
| `lib.js`, `messenger.js` | Cryptographic and messaging functions |
| `supabase.js` | Database connection |
| `test/` | Automated tests |
| `index.html` | Browser client |

## Running it locally

```bash
npm install
# create a .env file with your own values (see .env.example)
npm start
```

## Tests

```bash
npm test
```


## Known limitations

- Key Rotations
- The CA is a **demonstration CA**. Its keys are for coursework only and
  must never be reused for anything real.
- No independent security review


## Credits

- Android UI: forked from [B-L-Studios/Chat-UI-Compose](https://github.com/B-L-Studios/Chat-UI-Compose)
  [check and follow its licence]
- Built by Jimmy Kimotho, Strathmore University
