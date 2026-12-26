# Poly1305 MAC Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-poly1305-mac/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/reused_key.py` and read it. It already has three small functions:
   `block_number` and `tag_number` turn a message and a tag into numbers, and `make_tag` makes the
   tag of a message for somebody who knows the secret numbers r and s.
2. Run it. It prints what the game gives you and returns the tag of message 1 for a different
   message, so it wins no games yet.

   ```sh
   python3 run_game.py starters/reused_key.py
   ```

3. Change the program until it wins every game.
4. Then run the same program against a sender that uses a new key for each message:

   ```sh
   python3 run_game.py starters/reused_key.py --exercise one-time-keys
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | How the sender signed the two messages | What your program returns |
| --- | --- | --- |
| `reused-key` | one key for both messages | a new message and its 16-byte tag |
| `one-time-keys` | a new key for each message | the same, but here no program should win |

`oracle.info()` returns a dictionary with `message_1`, `tag_1`, `message_2` and `tag_2`. All four
values are bytes, and each tag has 16 bytes. You may call `oracle.info()` up to 8 times per game.
Your program returns two values, the message first: `return message, tag`.

Every game makes new random 32-byte keys and two new messages, such as `Pay Alice $10`. The two
messages always name two different people. You win when both of these are true:

1. Your message is different from message 1 and from message 2.
2. The receiver accepts your tag for it. The receiver always uses the key of message 1. In the
   first exercise that is also the key of message 2.

Your message must be text (UTF-8) of 1 to 16 bytes, and your tag must have exactly 16 bytes.
Anything else stops the game as an error. An error is never a win.

## The tag of a short message

The first 16 bytes of the key, read little-endian (lowest byte first), give the number r after
clamping: `r & 0x0ffffffc0ffffffc0ffffffc0fffffff`. Clamping sets 22 bits of r to 0. The last 16
bytes of the key give the number s.

A message of 1 to 16 bytes is one block. Add one byte `01` at its end and read the result
little-endian: this is the number c. The tag is `((c * r) % P + s) % 2**128` with
`P = 2**130 - 5`, written as 16 bytes, lowest byte first.

The last step, `% 2**128`, throws information away. Before you run your program, decide how often it
would win if it ignored that step: never, sometimes or always.

In Python, you divide by x modulo P when you multiply by `pow(x, -1, P)`.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games. After a lost game in the first exercise it also prints the
real r and s, so that you can compare them with yours.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. It is used for both exercises. Try it yourself first.
- `oracle.py`: the sender, the receiver and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`. The fixture holds published examples from RFC 8439 and
  tags made with OpenSSL.

The code here is a small teaching program. Real software should use a maintained and reviewed
library, and never sign two messages with the same Poly1305 key.
