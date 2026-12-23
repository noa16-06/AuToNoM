"""The animated logo: a slanted band of light over block letters, with dust."""

import random

_ART = {
    "A": ["  ███  ", " ██ ██ ", "███████", "██   ██", "██   ██"],
    "U": ["██   ██", "██   ██", "██   ██", "██   ██", " █████ "],
    "T": ["███████", "  ███  ", "  ███  ", "  ███  ", "  ███  "],
    "O": [" █████ ", "██   ██", "██   ██", "██   ██", " █████ "],
    "N": ["██   ██", "███  ██", "██ █ ██", "██  ███", "██   ██"],
    "M": ["██   ██", "███ ███", "██ █ ██", "██   ██", "██   ██"],
}
LOGO = [" ".join(_ART[c][row] for c in "AUTONOM") for row in range(5)]
WIDTH, HEIGHT = len(LOGO[0]) + 8, len(LOGO) + 2
SHADES = 7  # 0 is darkest
_DUST = "⠁⠂⠄⡀⢀⠠⠐⠈"


def make_stars(count=45):
    return {(random.randrange(WIDTH), random.randrange(HEIGHT)):
            (random.choice(_DUST), random.randrange(8)) for _ in range(count)}


def cells(step, stars):
    """Yield (x, y, character, shade) for one frame."""
    for y in range(HEIGHT):
        for x in range(WIDTH):
            row, col = y - 1, x - 4
            if 0 <= row < len(LOGO) and 0 <= col < len(LOGO[0]) and LOGO[row][col] != " ":
                distance = abs(x + y * 2 - step % (WIDTH + 30))
                yield x, y, "█", 6 if distance < 2 else 5 if distance < 4 else 4 if distance < 7 else 3
            elif (x, y) in stars:
                char, phase = stars[x, y]
                level = (step // 3 + phase) % 8
                if level < 5:
                    yield x, y, char, level % 3
