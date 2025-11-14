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
  // The signature will be on the output of stringifying the certificate
  // rather than on the certificate directly.
    const certString = JSON.stringify(certificate)
    const verified = await verifyWithECDSA(
      this.caPublicKey,
      Buffer.from(certString, 'utf-8'),
      signature
    )
    if (!verified) {
      throw ('Certificate signature could not be verified')
    }
    // store the certificate if verified
    const username = certificate.username
    this.certs[username] = certificate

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
      let cGov = null, ivGov = null;
      if (this.govPublicKey && this.govECDHKey) {
        // Derive shared secret with government
        const govSharedSecret = await computeDH(this.govECDHKey, this.govPublicKey);
        const aesGov = await HMACtoAESKey(govSharedSecret, "encryption");
        const ivGovLocal = genRandomSalt();
        // Prepare header for authenticatedData
        const tempHeader = {
          govEncryptionData: govEncryptionDataStr,
          EGPublicKey: await cryptoKeyToJSON(this.EGKeyPair.pub),
          iv: Array.from(iv),
          receiverIV: Array.from(iv),
          vGov: await cryptoKeyToJSON(this.govPublicKey)
        };
        const authenticatedData = JSON.stringify(tempHeader);
        const ciphertextGov = await encryptWithGCM(aesGov, plaintext, ivGovLocal, authenticatedData);
        cGov = ciphertextGov;
        ivGov = ivGovLocal;
      }
    // For government decryption, use the same IV for ivGov and receiverIV unless protocol specifies otherwise
    let header = {
      govEncryptionData: govEncryptionDataStr,
      EGPublicKey: await cryptoKeyToJSON(this.EGKeyPair.pub),
      iv: Array.from(iv),
      receiverIV: Array.from(iv),
      vGov: await cryptoKeyToJSON(this.govPublicKey),
      ivGov: null,
      cGov: null
    };
    if (this.govPublicKey && this.govECDHKey) {
      const govSharedSecret = await computeDH(this.govECDHKey, this.govPublicKey);
      const aesGov = await HMACtoAESKey(govSharedSecret, "encryption");
      const ivGovLocal = genRandomSalt();
      header.ivGov = Array.from(ivGovLocal);
      header.cGov = null;
      // Ensure deterministic serialization (field order)
      const tempAuthenticatedData = JSON.stringify({
        govEncryptionData: header.govEncryptionData,
        EGPublicKey: header.EGPublicKey,
        iv: header.iv,
        receiverIV: header.receiverIV,
        vGov: header.vGov,
        ivGov: header.ivGov,
        cGov: header.cGov
      });
      console.log('GOV ENCRYPT: tempAuthenticatedData:', tempAuthenticatedData);
      console.log('GOV ENCRYPT: ivGovLocal:', ivGovLocal);
      console.log('GOV ENCRYPT: plaintext:', plaintext);
      const ciphertextGov = await encryptWithGCM(aesGov, plaintext, ivGovLocal, tempAuthenticatedData);
      header.cGov = Array.from(new Uint8Array(ciphertextGov));
      // Ensure deterministic serialization for debug
      console.log('GOV ENCRYPT: authenticatedData:', JSON.stringify({
        govEncryptionData: header.govEncryptionData,
        EGPublicKey: header.EGPublicKey,
        iv: header.iv,
        receiverIV: header.receiverIV,
        vGov: header.vGov,
        ivGov: header.ivGov,
        cGov: header.cGov
      }));
    } else {
      header.cGov = null;
      header.ivGov = null;
    }
    // Transmit header as-is (all arrays)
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
