// Helper to canonicalize object keys (recursively, for nested objects)
function canonicalizeKeys(obj) {
  if (Array.isArray(obj)) return obj.map(canonicalizeKeys);
  if (obj && typeof obj === 'object') {
    const sorted = {};
    Object.keys(obj).sort().forEach(k => {
      sorted[k] = canonicalizeKeys(obj[k]);
    });
    return sorted;
  }
  return obj;
}
'use strict'

/** ******* Imports ********/

const {
  /* The following functions are all of the cryptographic
  primatives that you should need for this assignment.
  See lib.js for details on usage. */
  bufferToString,
  genRandomSalt,
  generateEG, // async
  computeDH, // async
  verifyWithECDSA, // async
  HMACtoAESKey, // async
  HMACtoHMACKey, // async
  HKDF, // async
  encryptWithGCM, // async
  decryptWithGCM,
  cryptoKeyToJSON, // async
  govEncryptionDataStr
} = require('./lib')

/** ******* Implementation ********/

class MessengerClient {
  constructor (certAuthorityPublicKey, govPublicKey) {
    // the certificate authority DSA public key is used to
    // verify the authenticity and integrity of certificates
    // of other users (see handout and receiveCertificate)

    // you can store data as needed in these objects.
    // Feel free to modify their structure as you see fit.
    this.caPublicKey = certAuthorityPublicKey
    this.govPublicKey = govPublicKey
    this.conns = {} // data for each active connection
    this.certs = {} // certificates of other users
    this.EGKeyPair = {} // keypair from generateCertificate
    this.govECDHKey = this.EGKeyPair.privateKey || this.EGKeyPair.sec;
    // Track received ciphertexts per sender for replay attack protection
    this.receivedMessages = {};
  }

  /**
   * Generate a certificate to be stored with the certificate authority.
   * The certificate must contain the field "username".
   *
   * Arguments:
   *   username: string
   *
   * Return Type: certificate object/dictionary
   */
  async generateCertificate (username) {
    this.EGKeyPair = await generateEG()
    this.govECDHKey = this.EGKeyPair.privateKey || this.EGKeyPair.sec;
    const exportedPubKey = await cryptoKeyToJSON(this.EGKeyPair.pub)
    const certificate = {
      username: username,
      //store the EGKeyPair in the certificate
      EGPublicKey: exportedPubKey

      
    }
    return certificate
  }

  /**
 * Receive and store another user's certificate.
 *
 * Arguments:
 *   certificate: certificate object/dictionary
 *   signature: ArrayBuffer
 *
 * Return Type: void
 */
  async receiveCertificate (certificate, signature) {
    // The signature is on the certificate data excluding the signature field.
    // Reconstruct the data for verification.
    const { username, email, EGPublicKey, issuedAt } = certificate;
    const canonicalEG = canonicalizeKeys(EGPublicKey);
    const certData = { username, email, issuedAt, EGPublicKey: canonicalEG };
const canonicalCertData = canonicalizeKeys(certData);
const certString = JSON.stringify(canonicalCertData);

    // Import CA public key from JWK (if not already a CryptoKey)
    let caCryptoKey = this.caPublicKey;
    if (caCryptoKey && caCryptoKey.kty === 'EC') {
      // If it's a JWK, import as CryptoKey
      caCryptoKey = await require('node:crypto').webcrypto.subtle.importKey(
        'jwk',
        this.caPublicKey,
        { name: 'ECDSA', namedCurve: 'P-384' },
        true,
        ['verify']
      );
    }

    // Detailed logging for debugging
    console.log('--- Certificate Verification Debug ---');
    console.log('Certificate data for verification:', certData);
    console.log('Stringified certificate data:', certString);
    console.log('Signature (base64):', typeof signature === 'string' ? signature : Buffer.from(signature).toString('base64'));
    console.log('Signature (Buffer):', Buffer.from(signature));
    console.log('CA public key JWK used for import:', this.caPublicKey);
    console.log('Imported CA public CryptoKey:', caCryptoKey);
    console.log('--------------------------------------');

    const verified = await verifyWithECDSA(
      caCryptoKey,
      certString, // pass as string, not Buffer
      signature
    );
    if (!verified) {
      console.error('Certificate verification failed. Data used:', certData);
      throw ('Certificate signature could not be verified');
    }
    // store the certificate if verified
    this.certs[username] = certificate;

  }

  /**
 * Generate the message to be sent to another user.
 *
 * Arguments:
 *   name: string
 *   plaintext: string
 *
 * Return Type: Tuple of [dictionary, ArrayBuffer]
 */
  async sendMessage (name, plaintext) {
    const recipientCert = this.certs[name]
    if (!recipientCert) {
      throw (`No certificate for user ${name}`)
    }
    // Import recipient's public key from JWK
    const importedPubKey = await require('node:crypto').webcrypto.subtle.importKey(
      'jwk',
      recipientCert.EGPublicKey,
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      []
    );
    // Use correct private key property
    const sharedSecret = await computeDH(this.EGKeyPair.sec, importedPubKey)
    const key = await HMACtoAESKey(sharedSecret, "encryption")
    const iv = genRandomSalt();
    const ciphertext = await encryptWithGCM(key, plaintext, iv);
      // Encrypt message for government (for lawful access)
      // let cGov = null, ivGov = null;
      // if (this.govPublicKey && this.govECDHKey) {
      //   // Derive shared secret with government
      //   const govSharedSecret = await computeDH(this.govECDHKey, this.govPublicKey);
      //   const aesGov = await HMACtoAESKey(govSharedSecret, "encryption");
      //   const ivGovLocal = genRandomSalt();
      //   // Prepare header for authenticatedData
      //   const tempHeader = {
      //     govEncryptionData: govEncryptionDataStr,
      //     EGPublicKey: await cryptoKeyToJSON(this.EGKeyPair.pub),
      //     iv: Array.from(iv),
      //     receiverIV: Array.from(iv),
      //     vGov: await cryptoKeyToJSON(this.govPublicKey)
      //   };
      //   const authenticatedData = JSON.stringify(tempHeader);
      //   const ciphertextGov = await encryptWithGCM(aesGov, plaintext, ivGovLocal, authenticatedData);
      //   cGov = ciphertextGov;
      //   ivGov = ivGovLocal;
      // }
    // Only sender's key is used for encryption; no government key logic
    let header = {
      govEncryptionData: govEncryptionDataStr,
      EGPublicKey: await cryptoKeyToJSON(this.EGKeyPair.pub),
      iv: Array.from(iv),
      receiverIV: Array.from(iv),
      // No government key fields
    };
    return [header, ciphertext]
  }

  /**
 * Decrypt a message received from another user.
 *
 * Arguments:
 *   name: string
 *   [header, ciphertext]: Tuple of [dictionary, ArrayBuffer]
 *
 * Return Type: string
 */
  async receiveMessage (name, [header, ciphertext]) {
    const recipientCert = this.certs[name]
    if (!recipientCert) {
      throw (`No certificate for user ${name}`)
    }
    // Replay attack protection: track received ciphertexts per sender
    if (!this.receivedMessages[name]) {
      this.receivedMessages[name] = new Set();
    }
    // Use ciphertext as identifier (convert to base64 string for Set)
    const ctString = Buffer.from(ciphertext).toString('base64');
    if (this.receivedMessages[name].has(ctString)) {
      throw new Error('Replay attack detected: message already received');
    }
    this.receivedMessages[name].add(ctString);

    // Import sender's public key from JWK
    const importedPubKey = await require('node:crypto').webcrypto.subtle.importKey(
      'jwk',
      recipientCert.EGPublicKey,
      { name: 'ECDH', namedCurve: 'P-384' },
      true,
      []
    );
    const sharedSecret = await computeDH(this.EGKeyPair.sec, importedPubKey)
    const key = await HMACtoAESKey(sharedSecret, "encryption")
    const iv = new Uint8Array(header.iv);
    const plaintextBuf = await decryptWithGCM(key, ciphertext, iv);
    return bufferToString(plaintextBuf)
  }
};

module.exports = {
  MessengerClient
}
