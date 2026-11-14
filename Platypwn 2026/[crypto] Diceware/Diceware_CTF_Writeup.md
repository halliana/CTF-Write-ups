# Diceware

## Challenge description

> Remember when we used [dice and dictionaries to generate passwords](https://www.eff.org/dice)? Well, no-one owns physical dictionaries anymore, and looking up words online would leak your precious passwords. Cryptography to the rescue: I’ve built a prototype password manager that fetches each word from the dictionary server without revealing it, using [single-server private information retrieval](https://en.wikipedia.org/wiki/Private_information_retrieval). That way, the database server can be fully untrusted! Check it out!

The challenge uses PIR to hide the selected dictionary entry from the wordlist server. That protects lookup privacy. The application still has to authenticate each response before decrypting and using it. The implementation did not do that, and a second endpoint let me observe how the decrypted result affected control flow.

## TL;DR

The password manager generates a six-word passphrase with four six-sided dice per word. At startup, six administrator lookups produce a phrase used as Flask's `SECRET_KEY`.

The wordlist server retained the encrypted queries beneath a directory it served with listings enabled. I identified the six administrator queries by matching their public Paillier modulus with the one exposed by an administrator-key operation. Paillier's additive homomorphism let me turn each encrypted one-hot selector into a chosen bit. A response that decoded to valid UTF-8 triggered the next callback; `0xff` stopped the request immediately. Both paths returned HTTP 500, so the callback count became a one-bit oracle.

Seventy-two probes recovered the six words. I checked their order against a genuine Flask session cookie, signed sessions for the protected routes, and received HTTP 200 with all three flags.

## 1. Application setup and trust boundaries

The relevant source files are included under `../original/crypto-diceware/`:

| File | Relevant behavior |
|---|---|
| `web/app/app.py` | Initializes the accounts and Flask key; defines `/reset_password`, `/_app_key`, `/flag`, and `/`. |
| `web/app/diceware.py` | Generates four-dice PIR queries, posts them to a caller-selected wordlist URL, decrypts the response, and decodes each word as UTF-8. |
| `inspire/src/pir.rs` | Implements the recursive one-hot PIR query and response decoding. |
| `inspire/src/pallier.rs` | Implements Paillier with \(g=n+1\). |
| `wordlist_server/src/main.rs` | Processes queries, saves query files, and serves static files. |
| `wordlists.Containerfile` | Places the temporary query directory under the static root. |

Startup generates separate Paillier clients for the administrator and ordinary users. The administrator client performs six lookups from `eff_short_wordlist_1.txt`; their result becomes `app.config['SECRET_KEY']`. Each word comes from four dice, so the wordlist has \(6^4=1296\) entries.

Three code paths mattered:

| Path | Finding |
|---|---|
| Wordlist server `/tmp/` | Directory listing exposed saved `.query` files under the static root. |
| `POST /_app_key` | Uses the administrator's private key to process responses from a wordlist URL supplied by the requester, then raises `NotImplementedError`. |
| `POST /reset_password` | Blocks the name `FlagUser` but does not authenticate ownership before resetting other accounts. |

The response's `Content-Type` header was checked, but that header is not proof of who produced the response. The application accepted arbitrary response bytes from the supplied URL and passed them to the private-key decoder.

## 2. Identifying the administrator queries

At the time of my live run, `/tmp/` listed 12 retained query files. All 12 parsed as complete 2048-bit Paillier queries with selector shape \((6,6,6,6)\). The ciphertexts did not reveal their selected positions.

I sent a probe through `/_app_key` to learn the administrator's public modulus. Comparing that modulus with the 12 archived queries identified six administrator queries. The other six used a different key.

| Query file | Recovered dice indices | Wordlist row | Word |
|---|---:|---:|---|
| `OMA00Smf.query` | `[3, 0, 1, 5]` | 659 | `mace` |
| `0xlJloYa.query` | `[1, 0, 0, 3]` | 219 | `cold` |
| `Pum4Ixwi.query` | `[1, 4, 5, 2]` | 392 | `evade` |
| `FtD8fCuh.query` | `[0, 5, 3, 1]` | 199 | `cleat` |
| `0xjNUpNt.query` | `[5, 2, 5, 3]` | 1185 | `tusk` |
| `eh12jzRV.query` | `[0, 1, 3, 3]` | 57 | `awake` |

Saved timestamps were useful for sorting, but the final validation did not depend on them. The solver checked the possible word orders against a genuine signed session cookie.

## 3. Constructing a chosen PIR response

The challenge's Paillier encryption uses \(g=n+1\):

$$
E_n(m;r)=(1+nm)r^n \pmod{n^2}.
$$

Setting \(r=1\) gives a valid ciphertext for any chosen plaintext \(m\):

$$
E_n(m;1)=1+nm \pmod{n^2}.
$$

Each query has four six-element encrypted one-hot selectors. In each selector, one ciphertext encrypts 1 and the rest encrypt 0. The selected slot is a zero-based die value from 0 to 5.

Let \(C_j\) be the ciphertext for slot \(j\). To test bit \(b\) of the hidden die, I multiplied the ciphertexts whose slot index has that bit set:

$$
C_b=\prod_{j:\;j\mathbin{\&}(1\ll b)\ne 0}C_j \pmod{n^2}.
$$

Paillier's homomorphism means the product decrypts to 0 or 1, depending on the selected slot's bit. Raising it to the 255th power changes the result to 0 or 255:

$$
D(C_b^{255}\bmod n^2)=255\cdot b_{\text{selected}}\pmod n.
$$

The client expects a recursive PIR response, not a single ciphertext. I started with the chosen ciphertext, split it into its low and high base-\(n\) parts, encrypted those parts with \(r=1\), and repeated the process for three levels. This produced the eight ciphertexts expected by the decoder. The solver serializes the response using the Rust `postcard` format, including its enum tag, vector length, and `BigUint` limbs.

## 4. Turning UTF-8 decoding into a one-bit oracle

`POST /_app_key` calls `generate_password(CLIENT_ADMIN, wordlist_url)`, then raises `NotImplementedError`. The application returned HTTP 500 for the successful path and the failing path, so the status code alone revealed nothing.

I watched the number of requests the password manager made to my callback:

- A response decoding to plaintext 0 becomes an empty byte string. Empty bytes are valid UTF-8, so the application starts the next word lookup. My listener returns an invalid PIR error on that second callback, stopping the request after two callbacks.
- A response decoding to plaintext 255 becomes the byte `0xff`. Strict UTF-8 decoding fails before the next lookup, so the request reaches the listener once.

I calibrated the branches before using them: plaintext 0 produced two callbacks, and plaintext 255 produced one. The visible HTTP status was 500 in both cases.

A die value has six possibilities, so three bits identify it. Each query contains four dice; six administrator queries therefore required:

$$
6\text{ queries}\times4\text{ selectors}\times3\text{ bits}=72\text{ probes}.
$$

For four zero-based dice indices \((d_0,d_1,d_2,d_3)\), the wordlist row is:

$$
i=216d_0+36d_1+6d_2+d_3.
$$

For example, `[3, 0, 1, 5]` gives \(3\cdot216+0\cdot36+1\cdot6+5=659\), which is `mace` in the supplied EFF wordlist.

## 5. Validating the phrase and signing sessions

The recovered phrase was:

```text
mace cold evade cleat tusk awake
```

To validate the word order, the solver registered a temporary account and saved the genuine Flask session cookie. It tested the possible permutations offline. The first permutation matched the cookie's signature, confirming the exact `SECRET_KEY`.

Flask's default session cookie is signed, not encrypted. With the signing key, I created sessions containing the values trusted by the application:

```json
{"is_admin": true}
{"user_name": "FlagUser"}
{"user_name": "Warmup User"}
```

The administrator route checked `session["is_admin"]`. The home route used `session["user_name"]` to display that account's stored entries. All three requests returned HTTP 200:

| Session value | Flag |
|---|---|
| `{"is_admin": true}` | `PP{g00d_r34ct10n_71m3::Fwk0fLsPjvuD}` |
| `{"user_name": "FlagUser"}` | `PP{k3y_r3u53_41l0wS_r3sp0ns3_r3u5e::QZVsHB4IVBE7}` |
| `{"user_name": "Warmup User"}` | `PP{y0u_4r3_7h3_5rv3r_n0w::rmvNY8RkXVUM}` |

The all-flags run used session forgery for Warmup User as well. The source also has a separate Warmup path: the reset handler protects FlagUser by name but does not require authentication for other accounts. The included `diceware_callback_warmup.py` demonstrates how a chosen PIR response can set Warmup User's password to a known phrase. That path is separate from the 72-probe administrator-key recovery.

## 6. Reproducing the solve

The [full solver](../solvers/diceware_all_flags.py) implements query parsing, the nested Postcard response, the callback oracle, cookie validation, and session signing. It needs Python 3.9+ and `requests`.

```bash
python3 -m pip install -r solvers/requirements.txt
python3 solvers/diceware_all_flags.py --selftest
python3 -u solvers/diceware_all_flags.py CHALLENGE_HOST \
  --callback http://YOUR_VPN_IP:9099
```

Use the active challenge host and an address on your VPN interface that the password-manager service can reach. The solver registers one temporary account for cookie validation and writes recovered bits to `diceware_progress.json`, allowing a run to resume after an interruption. The challenge must still be active, and the callback must be reachable from the service.

The independent Warmup reset solver is `../solvers/diceware_callback_warmup.py`. It also has an offline `--selftest` mode. Its live mode changes Warmup User's password.

## 7. What failed

PIR hid which word the client requested. It did not authenticate the wordlist response. The implementation combined an untrusted response URL, private-key decryption, and strict UTF-8 decoding, leaving observable error behavior.

The saved queries increased the impact because the administrator reused one key across six lookups and later `/_app_key` requests. Public file listing provided the ciphertexts; the decryption oracle recovered their plaintext choices; Flask trusted the resulting phrase to sign privilege-bearing sessions.

A safer design would authenticate PIR responses, restrict outbound wordlist URLs, store temporary queries outside the static root, and remove the unused `/_app_key` route. Flask's signing key should be generated independently with a cryptographically secure random generator. Password resets also need an authenticated account check.

## 8. References and further reading

**Source files in the release**

- `../original/crypto-diceware/web/app/app.py` — startup, account routes, app-key route, and flags.
- `../original/crypto-diceware/web/app/diceware.py` — PIR requests and word generation.
- `../original/crypto-diceware/inspire/src/pir.rs` — recursive PIR encoding and decoding.
- `../original/crypto-diceware/inspire/src/pallier.rs` — Paillier operations.
- `../original/crypto-diceware/wordlist_server/src/main.rs` and `wordlists.Containerfile` — query retention and static-file configuration.

**Background**

- Electronic Frontier Foundation, [Dice-Generated Passphrases](https://www.eff.org/dice).
- [Private information retrieval](https://en.wikipedia.org/wiki/Private_information_retrieval).
- Pascal Paillier, [“Public-Key Cryptosystems Based on Composite Degree Residuosity Classes”](https://doi.org/10.1007/3-540-48910-X_16).
- Eyal Kushilevitz and Rafail Ostrovsky, [“Replication is NOT Needed: SINGLE Database, Computationally-Private Information Retrieval”](https://doi.org/10.1109/SFCS.1997.646125).
- Flask, [session documentation](https://flask.palletsprojects.com/en/stable/quickstart/#sessions).
- ItsDangerous, [general concepts](https://itsdangerous.palletsprojects.com/en/stable/concepts/).
- Rust [`postcard`](https://docs.rs/postcard/latest/postcard/).

---

*Verification note: the query count, six query names and words, cookie match, and three flags above are from the live solver run against the user-supplied challenge instance. The local Paillier/Postcard self-test passed. The optional independent ItsDangerous compatibility check was skipped because the module was not installed; the recovered phrase still matched the genuine live cookie, and all three signed-session requests returned HTTP 200.*

