# SPAKE Gate Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-spake-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

Run only your own or trusted Python files. The native kit runs them with your local account’s
permissions, including access to files and the network available to that account.

1. Open `starters/weak_password.py` and read it. It already packs a password and two names into
   bytes for you.
2. Run it. It prints the two stolen records, but it wins no games yet.

   ```sh
   python3 run_game.py starters/weak_password.py
   ```

3. Change the program until it wins.
4. Copy your finished program into `starters/strong_password.py` and run that file. No game is won
   there, and the text after each game tells you which server let you in.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | The SPAKE2 user has | The SPAKE2+ user has |
| --- | --- | --- |
| `weak_password.py` | a password of 20 random characters | a password from the list |
| `strong_password.py` | a password of 20 random characters | a password of 20 random characters |

In both exercises your program receives two stolen records and a list of 64 common passwords:

- `oracle.info()` returns a dictionary with `words`, `spake2` and `spake2plus`. You may call it up to
  8 times in one game.
- `oracle.pbkdf2(inputs)` takes a list of byte strings and returns 80 bytes for each of them. It uses
  the salt and the 2,000 iterations of the SPAKE2+ record. Every byte string counts as one guess, and
  one game allows 128 guesses.

It returns two values: the secret value of the SPAKE2 client as 32 bytes, and the password of the
SPAKE2+ user as text.

How the SPAKE2+ client gets `w0` and `w1`: pack the password, the client name and the server name with
`password_input()`, and give the result to PBKDF2. Read the first 40 of the 80 output bytes as one
number, with the most significant byte first, and reduce it modulo `GROUP_ORDER`. This is `w0`. The last
40 bytes give `w1` in the same way. The server stores `w0` and the point `L = w1·P`, where `P`
is a fixed public point of the curve P-256. In the records, `w` and `w0` are written as 32 bytes, also
with the most significant byte first.

Every game registers two new users. You win when both servers let you in: the SPAKE2 server with
your 32 bytes, and the SPAKE2+ server with your password.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the two registrations, the theft and the rules of the game.
- `wordlist.txt`: the list of 64 passwords.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: SPAKE2 and SPAKE2+ in plain Python, and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The two protocols here are small teaching programs. Real software should use a maintained and
reviewed library, and many more PBKDF2 iterations or a stronger function for stretching passwords.
