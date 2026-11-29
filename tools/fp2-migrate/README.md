# fp2-migrate

Moves a stock Aqara FP2 to ESPHome (esphome_fp2_ng) over the air: a full
flash backup first, then an ESPHome bootstrap you adopt in the ESPHome Device
Builder. Linux, NetworkManager, root, and a Wi-Fi adapter with hotspot mode.

```bash
pipx install "git+https://github.com/JameZUK/esphome_fp2_ng#subdirectory=tools/fp2-migrate"
fp2-migrate doctor
fp2-migrate
```

Guide, options and how it works: [docs/ota-migration.md](../../docs/ota-migration.md).

Layout: `fp2migrate/` (the tool), `payloads/` (the backup canary, ESP-IDF, and
the ESPHome bootstrap; `payloads/build.sh` builds both), `tests/`
(`python -m unittest discover -s tests`).
