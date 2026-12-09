"""A 32-byte key as 24 words you can write down, and back again.

peer.py and rotate.py import this. Run by itself, `python words.py`, it
prints the words of a key it just made up, which nobody's chain names: part 3
uses that to play someone guessing. Hex is how a
program likes a key. A person copying 64 hex characters by hand gets one
wrong and never knows. Words are easier to read, to say and to check, and
the last word carries a checksum, so a slip is nearly always caught before
anything is signed (the check is one byte, so one random slip in 256 gets
past it, and is then refused for not being the key the chain names).

The list in words.txt is the BIP39 English list, the same 2048 words a
hardware wallet prints on its card. 2048 is 2 to the 11th, so each word
stands for 11 bits. A key is 32 bytes, 256 bits; one more byte, the first
byte of the key's SHA-256, makes 264 bits, which is 24 words exactly.

This is the app builder's code, not FastATP's: the library hands over the key
as bytes and has no opinion on how a person keeps it.
"""

import hashlib
from pathlib import Path

WORDS = (Path(__file__).parent / "words.txt").read_text().split()
NUMBER = {word: n for n, word in enumerate(WORDS)}  # each word's place in the list


def to_words(key: bytes) -> str:
    if len(key) != 32:
        raise ValueError(f"a key is 32 bytes, and this is {len(key)}")
    # the key, then one byte that depends on every bit of it
    bits = int.from_bytes(key + hashlib.sha256(key).digest()[:1], "big")
    # 264 bits, read 11 at a time from the left: 24 numbers below 2048, a word each
    return " ".join(WORDS[(bits >> (11 * place)) & 2047] for place in reversed(range(24)))


def from_words(text: str) -> bytes:
    """The key the words stand for. Raises ValueError, saying what is wrong,
    for anything that is not 24 words from the list that add up."""
    words = text.lower().split()
    if len(words) != 24:
        raise ValueError(f"a key is 24 words, and this is {len(words)}")
    bits = 0
    for place, word in enumerate(words, 1):
        if word not in NUMBER:
            raise ValueError(f"word {place}, {word!r}, is not on the list")
        bits = (bits << 11) | NUMBER[word]
    key, check = bits.to_bytes(33, "big")[:32], bits.to_bytes(33, "big")[32:]
    if hashlib.sha256(key).digest()[:1] != check:
        # a wrong word, or two words swapped: the last byte no longer matches the rest
        raise ValueError("the words do not add up: one is wrong, or two are swapped")
    return key


if __name__ == "__main__":
    import secrets

    print(to_words(secrets.token_bytes(32)))
