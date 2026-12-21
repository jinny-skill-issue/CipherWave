# Security model

## What CipherWave protects
| Asset | Protection |
|---|---|
| What is said in a recording | Keyed hop + permutation + phase mask per 32 ms frame, driven by AES-256-CTR |
| That the file was not changed | HMAC-SHA256 over header and samples, checked before decryption |
| Who sent it | Ed25519 signature over the header; expected sender enforced |
| Who can open it | X25519 with the recipient's key; recipient fingerprint in the header |

## Attacker we assume
Records everything on the channel, has unlimited time, may know some earlier recordings
(known-plaintext), may change or replay files, may pretend to be someone else.

## What is NOT protected (by design)
* **Timing and loudness** of the signal (each frame keeps its energy).
* The 0 Hz and Nyquist frequency bins.
* **Recipient-side forward secrecy in file mode**: a stolen `dh.key` opens old files sent to that person.
  The live `Session` handshake is forward secret.
* A compromised computer or a user who hands over their key (see the HUMINT section of the report).

## Reporting
This is a student project and is not audited. Please open a GitHub issue for any problem you find.
