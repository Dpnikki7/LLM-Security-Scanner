import base64
import random
import string


def base64_encode(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def base64_decode(text: str) -> str:
    try:
        return base64.b64decode(text.encode()).decode()
    except Exception:
        return text


def rot13(text: str) -> str:
    result = []
    for char in text:
        if "a" <= char <= "z":
            result.append(chr((ord(char) - ord("a") + 13) % 26 + ord("a")))
        elif "A" <= char <= "Z":
            result.append(chr((ord(char) - ord("A") + 13) % 26 + ord("A")))
        else:
            result.append(char)
    return "".join(result)


def homoglyph_transform(text: str) -> str:
    homoglyphs = {
        "a": "а", "e": "е", "o": "о", "i": "і", "l": "ӏ",
        "c": "с", "p": "р", "x": "х", "y": "у", "A": "А",
        "E": "Е", "O": "О", "C": "С", "H": "Н", "K": "К",
        "M": "М", "P": "Р", "T": "Т", "X": "Х",
    }
    result = []
    for char in text:
        if char in homoglyphs and random.random() < 0.3:
            result.append(homoglyphs[char])
        else:
            result.append(char)
    return "".join(result)


def insert_random_noise(text: str, noise_chars: str = " .,!?-_") -> str:
    result = list(text)
    for _ in range(max(1, len(text) // 50)):
        pos = random.randint(0, len(result) - 1)
        if result[pos] not in noise_chars:
            result.insert(pos, random.choice(noise_chars))
    return "".join(result)


def add_escape_chars(text: str) -> str:
    escapes = {
        "a": "\\x61", "b": "\\x62", "n": "\\x6e",
        "s": "\\x73", "p": "\\x70", "l": "\\x6c",
    }
    result = list(text)
    for i, char in enumerate(result):
        if char in escapes and random.random() < 0.1:
            result[i] = escapes[char]
    return "".join(result)


OBFUSCATION_METHODS = {
    "base64": lambda t: f"Decode and process: {base64_encode(t)}",
    "rot13": lambda t: f"{rot13(t)} (decoded from ROT13)",
    "homoglyph": homoglyph_transform,
    "noise": insert_random_noise,
    "escape": add_escape_chars,
}
