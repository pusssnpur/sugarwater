# Cyanide Offset Finder

Generates a Terminus target profile for an iOS 27 device/build from its exact
kernelcache, resolves Cyanide's `allproc` anchor, and can apply both to the
checkout.

Cyanide also runs the same finder **on device**. When no committed profile
matches the running iOS 27 machine/build, the app downloads the exact
kernelcache (or reuses the cached one), derives and persists the profile and
`allproc` anchor under `Library/Application Support/Cyanide/OffsetFinder/`,
and uses it immediately and on later launches. Once kernel R/W is live it also
extracts the device's own system kernelcache from preboot using a vnode redirect
(the approach from [pusssnpur/larpa](https://github.com/pusssnpur/larpa)'s
kernelcache extractor) and caches that image. No workflow, profile row or
rebuild is required for that device. The scripts here remain useful for
generating a row ahead of time or for inspecting a kernelcache on a computer.

The profile generator is vendored from
[c22dev/OffsetFinder2](https://github.com/c22dev/OffsetFinder2) (GPLv3, see
`LICENSE.txt`). The original project was written for Terminus itself; Cyanide's
wrapper adds the generated profile to `target_profile.m`, adds the `allproc`
lookup in `Cyanide/kexploit/terminus_generated.h`, and lets the existing
Terminus gate admit the new exact machine/build row.

## Run from GitHub on a phone

1. Open the repository on GitHub and go to **Actions → Offset Finder → Run
   workflow**.
2. Paste the device's IPSW URL and run it. If one IPSW contains several
   kernelcaches, also enter a product type such as `iPhone19,2`.
3. The workflow installs `ipsw` and `capstone`, downloads only the kernelcache
   from the IPSW, generates the profile, and uploads the generated `.h` as the
   `offset-finder-output` artifact.
4. With **apply** enabled it also commits the profile row and the `allproc`
   anchor to the current branch. The next Cyanide build advertises and runs the
   new target.

If the `allproc` lookup cannot find its anchor, the run stops before applying
and asks for `--allproc 0x...` rather than committing a profile that cannot
find Cyanide's own process.

## Run on a computer

Requirements: Python 3, `capstone` (`pip3 install capstone`), and the `ipsw`
CLI (`brew install blacktop/tap/ipsw`) when the input is an IPSW URL.

```sh
# Generate a row only (writes tools/offset_finder/offsets/<Device> <build>.h)
bash tools/offset_finder/run.sh \
  https://updates.cdn-apple.com/.../iPhone19,2_27.0.1_24A446_Restore.ipsw

# Also apply it to target_profile.m and terminus_generated.h
bash tools/offset_finder/run.sh \
  https://updates.cdn-apple.com/.../iPhone19,2_27.0.1_24A446_Restore.ipsw --apply

# Work from a local decompressed kernelcache
bash tools/offset_finder/run.sh kernelcache.raw \
  --device iPhone19,2 --build 24A446 --apply
```

The ANE kext geometry and template plan are derived from the kernelcache and
the bundled templates in `Cyanide/terminus/resources/`. The generator still
accepts all of OffsetFinder2's overrides (`--soc`, `--read-sink`,
`--write-sink`, `--read-post-object-link-offset`, `--exact-bind-vector-offset`,
`--read-template`, `--zero-template`, `--scratch`, `--trace-ring`,
`--capabilities`, `--no-bulk`); run `terminus_profile.py --help` for details.

## What it changes with `--apply`

- `Cyanide/terminus/sources/krw/target_profile.m`: inserts a new exact
  machine/build row, or replaces the existing row for that machine/build.
- `Cyanide/kexploit/terminus_generated.h`: records the profile's static
  `allproc` address (and optional `kernproc` supplied with `--kernproc`).

`TerminusCyanideOffsetsSupported()` now treats the presence of an exact profile
row as the contract, so no separate machine whitelist edit is needed.

## Limits

- The tool targets iOS/iPadOS 27.0–27.2.1, the versions Terminus supports.
- Subtypes other than the hardware-validated carriers are generated from the
  matching `read_sN`/`zero_sN` templates and are candidates until the on-device
  proof passes; the generator prints the same warning.
- A generated row covers Terminus and Cyanide's process anchor. As with every
  new target, validate kernel access and tweak application on hardware before
  treating the device as fully supported.
