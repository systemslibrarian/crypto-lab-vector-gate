# Vector Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-vector-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/altered_signature.py` and read it. It already splits the signature into R and S.
2. Run it. It returns the signature it was given, so it wins no games yet.

   ```sh
   python3 run_game.py starters/altered_signature.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Every game makes a new Ed25519 key pair and a new payment message, and signs the message once.
Your program returns the same message with different 64 bytes that the verifier with the range
rule off still accepts. That is a changed signature for a message that was already signed. It is
not a forgery on a new message: no new message gets a signature, and you never need the private key.
This weakness is called signature malleability.

Both verifiers check the equation [S]B = R + [k]A, where [S]B means S times the point B. R and S are
the two halves of the signature, A is the public key, B is the base point (a fixed point of Ed25519),
and k is computed from R, A and the message with SHA-512.
The verifier with the range rule on also requires S to be smaller than
L = 2²⁵² + 27742317777372353535851937790883648493. The verifier with the range rule off skips that
rule.

| Call | What it gives you |
| --- | --- |
| `oracle.info()["public_key"]` | the public key A, 32 bytes |
| `oracle.info()["message"]` | the signed message, as bytes |
| `oracle.info()["signature"]` | its signature, 64 bytes: R (32 bytes), then S (32 bytes, lowest byte first) |
| `oracle.sign(message)` | the 64-byte signature of a message of your choice, at most 256 bytes |

You may call `oracle.info()` up to 8 times and `oracle.sign(message)` up to 3 times per game.
Every signature that `oracle.sign` returns counts as handed out.

Return two bytes values: `return message, signature`. The signature must be exactly 64 bytes.
To read S, use `int.from_bytes(signature[32:], "little")`; to write a number S as 32 bytes, use
`S.to_bytes(32, "little")`.

You win a game when four things are true:

1. The message is one that was signed in this game, byte for byte.
2. Your 64 bytes differ from every signature that the game handed out.
3. The verifier with the range rule off accepts them.
4. The verifier with the range rule on rejects the same bytes.

This matters to a system that uses the signature bytes as the name of a payment: without the range
rule, the same signed payment can arrive a second time under a new name.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two verifiers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve arithmetic, the signer and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The code here is made for reading. It is slow and does not protect secrets. Real programs should use a
maintained signature library that checks that S is smaller than L.
