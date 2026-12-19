# Bundled fonts

Vaultwerk embeds these fonts as Qt resources (`:/vaultwerk/fonts/`) and registers them at startup with
`QFontDatabase`. If a file is missing or fails to load, the stylesheet falls back to Segoe UI and
Cascadia Mono.

| Family | Version | Files | Licence | Source |
|---|---|---|---|---|
| Space Grotesk | 2.0.0 | `SpaceGrotesk-Regular.ttf`, `SpaceGrotesk-Medium.ttf`, `SpaceGrotesk-Bold.ttf` (static TTF) | SIL Open Font License 1.1, see `OFL-SpaceGrotesk.txt` | https://github.com/floriankarsten/space-grotesk |
| Geist | 1.10.0 | `Geist-Regular.ttf`, `Geist-Medium.ttf`, `Geist-SemiBold.ttf`, `Geist-Bold.ttf` | SIL Open Font License 1.1, see `OFL-Geist.txt` | https://github.com/vercel/geist-font |
| Geist Mono | 1.10.0 | `GeistMono-Regular.ttf`, `GeistMono-Medium.ttf`, `GeistMono-SemiBold.ttf` | SIL Open Font License 1.1, see `OFL-Geist.txt` | https://github.com/vercel/geist-font |

The font files are unmodified copies of the upstream release files. The licence texts must ship with
any redistribution of the fonts.
