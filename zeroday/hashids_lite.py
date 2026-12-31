"""Minimal Hashids encoder (encode-only), implemented from the public
Hashids algorithm specification so continue-code style oracles can be
tested without an optional third-party dependency silently disabling
the module (Juice audit: the finisher no-opped when `hashids` was not
installed). Encode only — that is all a progress-token oracle test
needs; decoding foreign tokens is out of scope.
"""

from __future__ import annotations

_SEPS = "cfhistuCFHISTU"


def _consistent_shuffle(alphabet: str, salt: str) -> str:
    if not salt:
        return alphabet
    chars = list(alphabet)
    v = p = 0
    for i in range(len(chars) - 1, 0, -1):
        v %= len(salt)
        integer = ord(salt[v])
        p += integer
        j = (integer + v + p) % i
        chars[i], chars[j] = chars[j], chars[i]
        v += 1
    return "".join(chars)


def _hash(number: int, alphabet: str) -> str:
    out = ""
    length = len(alphabet)
    while True:
        out = alphabet[number % length] + out
        number //= length
        if not number:
            return out


class HashidsLite:
    """Hashids(salt, min_length, alphabet).encode(*numbers) -> str."""

    def __init__(self, salt: str = "", min_length: int = 0,
                 alphabet: str = (
                     "abcdefghijklmnopqrstuvwxyz"
                     "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890")):
        unique = "".join(dict.fromkeys(alphabet))
        seps = "".join(c for c in _SEPS if c in unique)
        alphabet = "".join(c for c in unique if c not in _SEPS)
        seps = _consistent_shuffle(seps, salt)
        if not seps or len(alphabet) / len(seps) > 3.5:
            seps_len = -(-len(alphabet) // 4)  # ceil
            if seps_len == 1:
                seps_len += 1
            if seps_len > len(seps):
                diff = seps_len - len(seps)
                seps += alphabet[:diff]
                alphabet = alphabet[diff:]
            else:
                seps = seps[:seps_len]
        alphabet = _consistent_shuffle(alphabet, salt)
        guard_count = -(-len(alphabet) // 12)
        if len(alphabet) < 3:
            guards = seps[:guard_count]
            seps = seps[guard_count:]
        else:
            guards = alphabet[:guard_count]
            alphabet = alphabet[guard_count:]
        self.salt = salt
        self.min_length = min_length
        self.alphabet = alphabet
        self.seps = seps
        self.guards = guards

    def encode(self, *numbers: int) -> str:
        if not numbers or any(not isinstance(n, int) or n < 0
                              for n in numbers):
            return ""
        numbers_hash = sum(n % (i + 100) for i, n in enumerate(numbers))
        alphabet = self.alphabet
        lottery = alphabet[numbers_hash % len(alphabet)]
        out = lottery
        for i, number in enumerate(numbers):
            buffer = lottery + self.salt + alphabet
            alphabet = _consistent_shuffle(
                alphabet, buffer[:len(alphabet)])
            last = _hash(number, alphabet)
            out += last
            if i + 1 < len(numbers):
                number %= ord(last[0]) + i
                out += self.seps[number % len(self.seps)]
        if len(out) < self.min_length:
            guard_index = (numbers_hash + ord(out[0])) % len(self.guards)
            out = self.guards[guard_index] + out
            if len(out) < self.min_length:
                guard_index = (numbers_hash + ord(out[2])) % len(self.guards)
                out += self.guards[guard_index]
        half = len(alphabet) // 2
        while len(out) < self.min_length:
            alphabet = _consistent_shuffle(alphabet, alphabet)
            out = alphabet[half:] + out + alphabet[:half]
            excess = len(out) - self.min_length
            if excess > 0:
                out = out[excess // 2:excess // 2 + self.min_length]
        return out
