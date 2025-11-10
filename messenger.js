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
          // proceed to encrypt the message
      const sharedSecret = await computeDH(recipientCert.EGPublicKey, this.EGKeyPair.priv)
      const key = await HMACtoAESKey(sharedSecret)
    
    const header = {
      govEncryptionData: govEncryptionDataStr(this.govPublicKey),
      EGPublicKey: await cryptoKeyToJSON(this.EGKeyPair.pub)

    }
    const ciphertext = await encryptWithGCM(key, plaintext)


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

    const sharedSecret = await computeDH(recipientCert.EGPublicKey, this.EGKeyPair.priv)
    const key = await HMACtoAESKey(sharedSecret)

    await decryptWithGCM(key, ciphertext)
    
    const plaintext = await decryptWithGCM(key, ciphertext)


    return plaintext
  }
};

module.exports = {
  MessengerClient
}
