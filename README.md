# Rise Fast Save & Load

REFramework plugin for Monster Hunter Rise (PC / Steam Deck) that makes saving about 3–4x faster and loading
quicker. It replaces the game's slow save-file key encryption with a fast equivalent, checks every save on
disk, and falls back to the game's own code if anything doesn't match.

| | Steam Deck OLED: off | Steam Deck OLED: on | Ryzen 7 9700X: off | Ryzen 7 9700X: on |
|---|---|---|---|---|
| Loading a save | 14.01 s | 10.38 s (−26 %) | 8.24 s | 7.36 s (−11 %) |
| Saving from the menu | 5.30 s | 1.28 s (−76 %) | 2.14 s | 0.77 s (−64 %) |
| Save & return to title | 7.71 s | 3.64 s (−53 %) | 4.46 s | 3.36 s (−25 %) |
| Total | 27.02 s | 15.30 s (−43 %) | 14.83 s | 11.48 s (−23 %) |

Sunbreak v16.0.2.0. Steam Deck: measured on video, internal storage. PC: median of 3 runs, timed in game from
the start of the action until the game is ready, with the mod switched off or on in its menu.

https://github.com/user-attachments/assets/6044457e-9d30-4e8c-ad71-29a8eccea4be


## Contents

- `CitrusHook/citrus_fast.cpp`: the plugin (`rise_fast.dll`), plus its offline test build (`/DCITRUS_TEST`).
- `CitrusHook/rise_fast_menu.lua`: the REFramework script (menu, removal of the 1 s wait, re-save on failure,
  stopwatch).
- `CitrusHook/curves.h`: parameters of the game's 128 curves.
- `CitrusHook/rise_fast.txt`: example configuration.

## Building

Visual Studio 2022 or newer (x64 Native Tools prompt):

```
cl /O2 /LD /utf-8 /EHsc /MT /W3 /std:c++17 CitrusHook\citrus_fast.cpp /Fe:rise_fast.dll
cl /O2 /utf-8 /EHsc /MT /W3 /std:c++17 /DCITRUS_TEST CitrusHook\citrus_fast.cpp /Fe:citrus_test.exe
```

## Installing

Copy `rise_fast.dll` to `reframework/plugins`, `rise_fast_menu.lua` to `reframework/autorun` and
`CitrusHook/rise_fast.txt` to `reframework/data`. Requires REFramework; the in-game menu needs
"Custom In-Game Mod Menu API".
