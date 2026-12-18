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

[Watch the comparison on YouTube](https://www.youtube.com/watch?v=9dRh7qIOics)

## Why the game saves slowly

On PC, Rise encrypts the whole save file (about 7 MB) every time it saves. The format, called CITRUS, is tied
to your Steam account:

- The file is split into 28 blocks of 256 KiB, and each block gets new random AES keys.
- Those keys are locked with elliptic-curve encryption (EC-ElGamal), inside a heavily obfuscated part of the
  game.

That key step is the bottleneck. The game's own code takes 50–60 ms per block, so about 1.4 s of every save
and 1.6 s of every load are spent locking and unlocking keys. By comparison, encrypting the data itself takes
about 0.2 s and writing it to disk about 10 ms. On top of that, the game shows the "Saving" icon for at least
1 s.

The work runs on the CPU, mostly on a single thread. That is why a faster SSD doesn't help, and why it hurts
more on the Steam Deck, whose CPU is slower.

## How the mod works

- **Same math, faster code.** The plugin replaces only the key step with a fast version of the same math:
  about 1 ms per block instead of about 55 ms.
- **Same file format.** It doesn't touch your game data, the data encryption, the checksums or the file
  format. The game and save editors read the files exactly as before.
- **Every key is checked before writing.** Each key the plugin locks is unlocked again and compared before
  anything reaches the disk. If they don't match, that block falls back to the game's own code.
- **Loads are compared with the game.** On every load, the first block is also unlocked with the game's own
  code and must give the same result.
- **Every save is read back.** After each save, the plugin reads the files back from disk and checks them
  completely: every block is decrypted and every hash is verified. Only then does the script remove the 1 s
  "Saving" wait.
- **A failed check turns the mod off.** If any check fails, the mod turns itself off for the rest of the
  session. The game then saves again with its own code as soon as you are in the village.
- **Your existing saves are checked first.** At start-up, the mod checks your save files before it speeds
  anything up.
- **Checked saves are backed up.** Every save that passes the check is copied to
  `reframework/data/rise_fast_backups`, and the previous copy is kept as `.prev`.

If you uninstall the mod, your saves keep working: they are normal game saves.

## Is my save safe?

Very likely, yes. Testing so far:

- Everything the mod writes was cross-checked with a separate decryptor written independently, on all 128 of
  the game's curves.
- Save files damaged on purpose, in 7 different ways, are all rejected.
- A simulated failure ends exactly as designed: the mod switches off and the game saves again with its own
  code.

> [!WARNING]
> The chance of this mod corrupting a save is low, but it is never zero: no mod can promise that. The same
> goes for the base game. A crash, a power cut or a disk error during a save can corrupt it, with or without
> mods. Whatever you use, keep your own copy of your save folder:
> `Steam\userdata\<your account>\1446780\remote\win64_save`.

To restore a save, close the game and copy the files from your copy, or from
`reframework/data/rise_fast_backups`, back into that folder. If Steam then reports a Cloud conflict, keep the
local files.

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
