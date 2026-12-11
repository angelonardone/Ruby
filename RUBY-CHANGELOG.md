# Ruby changelog

Ruby's own versions. [CHANGELOG.md](./CHANGELOG.md) is Jade's (upstream) changelog and is kept as it is.

The firmware version shown on the device and returned as `JADE_VERSION` by `get_version_info` is the nearest
`ruby-*` git tag (see the top of [CMakeLists.txt](./CMakeLists.txt)): `ruby-1.0.0` for the release,
`ruby-1.0.0-3-gabcdef12` for a development build 3 commits later, plus `-dirty` when a source file was changed.
Jade's tags (`1.0.41`, …) are ignored, so merging upstream Jade does not change Ruby's version. The protocol keeps
Jade's names (`JADE_VERSION`, `JADE_STATE`, …) on purpose: clients depend on them.

## [ruby-1.0.6] - 2026-12-11

ruby-1.0.5 plus the master's requests R1 and R2 of 2026-12-10 (DistributedCryptography docs
`ruby-machine-requests.md`). Blockstream Jade stays at `661fa0fa` (the 19 newer upstream commits are for a later
version).

### Release firmware without the debug handlers (R1)

- The boards' builds (`configs/sdkconfig_ruby_m5basic.defaults`, `configs/sdkconfig_ruby_m5fire.defaults`,
  `Dockerfile.m5basic`, `Dockerfile.m5fire`) are **release** builds: no `CONFIG_DEBUG_MODE`. Up to 1.0.5 they had it,
  so Ruby answered, before the PIN, `debug_set_mnemonic` (load words sent by the computer), `debug_clean_reset` (wipe
  Ruby), `debug_handshake`, `debug_selfcheck`, `debug_scan_qr` and `get_bip85_rsa_entropy`, and `get_otp_code` took
  an `override` counter / time. A release build has none of them (they are compiled out: Ruby answers *Unknown
  method*), and it **restricts Ruby to the network type** of its first unlock (a TestNet / RegTest Ruby refuses
  MainNet and the other way round), as Blockstream's release Jade.
- A debug build of a board, for tests only: `docker build --build-arg RUBY_DEBUG=1 -f Dockerfile.m5basic ...`.
- The emulators stay debug builds (TestRuby and the CI need the debug handlers); `tools/switch_to.sh qemu ... --release`
  builds an emulator without them, as the boards (used to test the application against the release firmware).
- `get_version_info` reports `JADE_FREE_SPIRAM` in a release build too (the other memory fields stay debug only): the
  application learns from it the largest message Ruby takes (17 KB without PSRAM, 401 KB with PSRAM) and refuses a
  payment that would not fit before sending it. Without it, a release Ruby would have been sent payments it can not
  take.

### Delegated groups Ruby can not sign are refused at registration (R2)

- `register_group` type `segwit-delegated`: at most **14 members**. The witness script is 41 + 34 x members bytes and
  Ruby / Jade sign only scripts of at most 520 bytes (`WALLY_SCRIPTSIG_MAX_LEN`), so 1.0.5 registered groups of 15 or
  16 members it could never sign. Now: *Too many members: Ruby signs a Delegated group of at most 14 members*.
- Multi Signature (`register_multisig`) was already limited to 15 signers (`MAX_ALLOWED_SIGNERS`, script 513 bytes);
  the Taproot groups are limited by their leaves (`MAX_GROUP_LEAVES`); the Time Encrypted Vault is not registered.

### The emulator's screens name USB (R4)

- The PIN screen names the interface that asks (since 1.0.5): *Unlock Ruby (USB)* on a board. The emulator showed
  *Unlock Ruby (QEMU_TCP)*; it now shows *(USB)* too, as the board it emulates (the documentation's pictures come
  from it). `get_version_info` still reports `JADE_INTERFACE` `QEMU_TCP`.

## [ruby-1.0.5] - 2026-12-10

ruby-1.0.4 plus the SegWit default of the DistributedCryptography application (its docs `segwit-default.md` and
`ruby-segwit-handoff.md`, 2026-12-09: new wallets are BIP84, the groups are native P2WSH, Taproot is deprecated) and
Blockstream Jade up to `661fa0fa`.

### Merged from Jade (upstream/master `661fa0fa`, 62 commits)

Among them: `auth_user` / `logout` check that the request comes from the interface that unlocked Ruby, and the PIN
screen names that interface ("Unlock Ruby (USB)"); message and input buffers cleaned after use; the OTA hash check;
registered multisig keys must be unique; wally `release_1.6.1` + 6 fixes; and **the segwit fee warning**: a payment
that signs SegWit v0 inputs, with more than one input, whose coins come without the transaction that created them
(`non_witness_utxo`) can not have its fee verified. Ruby then shows the fee it can verify with "Fee not final" and,
after it, "Fee may be higher than shown. Sign anyway?". Inside Ruby's fee options (one screen for every fee level of
a group payment) the same check applies; the fee levels are compared with the fee the transaction claims. The
DistributedCryptography application sends the previous transactions, so its payments never show the warning.
Zero-value inputs are refused. New help links: `/ruby/signtx`, `/ruby/fees`, `/ruby/inputs`.

### BIP84 wallets

- `get_utility_keys` takes an optional `purpose`: 86 (the default, as before) or 84. The keys are the same hardened
  children (1000'/0' ... 6000') of `m/<purpose>'/c'/0'`. The reply names the `purpose`, so the application refuses
  an older Ruby that would have ignored it.
- The HSM on Ruby has one per purpose: every `hsm_*` call takes the optional `purpose` (86 default, 84), keys
  `m/<purpose>'/c'/0'/<branch>'/<generation>'/<index>'`, generations stored per purpose (the BIP86 ones keep their
  storage names `hsmgen6000` / `hsmgen7000`; BIP84: `hsm84g6000` / `hsm84g7000`). The replies name the `purpose`.
  The branch `m/84'/c'/0'/7000'` is reserved exactly as `m/86'/c'/0'/7000'` (never exported, never signed by a PSBT).
  The HSM confirmation shows `XXXXXXXX BIP84 gen N`.
- Signing P2WPKH coins and recognising the P2WPKH change is Jade's own code.

### The Delegated group in P2WSH

- New group type `segwit-delegated` (`register_group`, `main/group.[ch]`): the application's Delegated Multi Signature
  group in native P2WSH (GroupType 35), miniscript `or_d(pk(owner),multi(k,members))` =
  `<owner> CHECKSIG IFDUP NOTIF k <m1> ... <mn> n CHECKMULTISIG ENDIF`, every key derived at the address index from
  the participant's chain xpub, the members in the order of their serialized xpubs (as the library). 2 to 16 members,
  any k (no combinations): `MAX_GROUP_SIGNERS` is now 16 for every type (the Taproot ones stay bound by their 2000
  leaves). On Ruby it is listed as "Delegated"; the Taproot ones are now "Taproot Delegated" / "Taproot Multi Sig.".
- `sign_psbt`: a P2WSH input whose script is a registered SegWit group's address at Ruby's key path is a group input:
  when every input signed is of that group, its change is recognised and not shown (Taproot groups: as before). The
  records are searched once per payment, so other P2WSH payments (Multi Signature) stay as fast as before.
- Members, owner and the Time Encrypted Vault in P2WSH (GroupType 25, `or_d(pk(owner),and_v(v:after(t),
  and_v(v:hash256(H),multi(1,members))))`) are signed as any P2WSH input (Jade): no firmware change was needed for
  them. Ruby signs SegWit v0 inputs only with SIGHASH_ALL (the software signer of the vault uses ALL|ANYONECANPAY).

## [ruby-1.0.4] - 2026-12-07

ruby-1.0.3 plus (DistributedCryptography docs `ruby-menus-cleanup-2026-12-07.md`):

### Three menus removed

A Ruby wallet of the DistributedCryptography application is its recovery words alone, behind a PIN and the wallet's
oracle. Three Jade features did not fit that and are gone from the menus:

- **Export Xpub** (*Options > Wallet*): the item, `display_xpub_qr()` and the screen that drew the account xpub as
  a QR. *Wallet* now lists *Registered Wallets* and *BIP85*. The RPC `get_xpub` stays (see below).
- **BIP39 Passphrase** (*Options* of a Ruby with no wallet and of a locked Ruby): the item, its Frequency / Method
  screens and the passphrase keyboards. **Ruby always derives the wallet with the empty passphrase**, also on a Ruby
  where an older firmware stored *Always Ask* or *Next Login Only*: `keychain_get_passphrase_freq()` answers
  `PASSPHRASE_NEVER` whatever the stored flags say and `get_passphrase()` (`main/process/mnemonic.c`) gives the empty
  string. `debug_set_mnemonic` (debug builds) refuses a non-empty `passphrase`. **A wallet that was used WITH a
  passphrase on an older Ruby opens as the wallet of its words without the passphrase** (another fingerprint): move
  its coins before updating.
- **Temporary Signer** (same two menus): the item and its "temporarily log in with a recovery phrase" question.
  *Options* of a Ruby with no wallet is now *Settings*; of a locked Ruby, *Device*. The temporary wallet itself
  stays in the code for `debug_set_mnemonic` / `set_seed` (debug builds, the tests) and for the QR mode of boards with
  a camera, which Ruby's boards (M5Stack Basic, FIRE) do not build. `restore_seed` and Replace Ruby never used it.

Help links no longer shown on the M5 boards: `/ruby/xpub`, `/ruby/passphrase`, `/ruby/temporary`.

### The master xpub does not leave Ruby

- **New RPC `get_master_fingerprint`**: the 4-byte fingerprint of the master key, no parameters, no screen, only for
  the host that unlocked Ruby with the PIN.
- **`get_xpub` answers only for an account or below it**: a path of at least three indexes, the first three
  hardened, purpose 44', 48', 49', 84' or 86' (`ruby_xpub_path_allowed`, `main/utils/util.h`). The empty path (the
  master xpub), `m/86'`, `m/86'/0'`, a non-hardened account and any other purpose are refused with
  `CBOR_RPC_BAD_PARAMETERS`. **A deliberate difference from Jade**, which answers the empty path (HWI asks for it):
  the application only wanted the fingerprint, and the master public key + chain code is the worst key that can
  leave the device (one non-hardened private key below it, or the discrete logarithm of the public key, gives the
  master private key: every account and every hardened branch). Programs written for Jade that read the master
  xpub do not work with Ruby.
- `jadepy`: `get_master_fingerprint()`. `docs/index.rst`, section "Ruby specific".

Needs DistricutedCryptographyLib with `RubyClient.GetMasterFingerprint` using the new call (it falls back to the
master xpub on a device that answers "Unknown method": an official Jade, a Ruby before 1.0.4). An older library with
Ruby 1.0.4 fails with "Ruby gives the xpub of an account only".

## [ruby-1.0.3] - 2026-12-07

ruby-1.0.2 plus:

### Restore a wallet from 15, 18 or 21 words

A wallet can be restored on Ruby from **every BIP39 length up to 24 words: 12, 15, 18, 21 or 24** (Jade and Ruby
up to 1.0.2: 12 or 24 only), so the recovery phrase of another wallet or hardware key (a Trezor set up with 18
words, a 15-word phrase, ...) can be moved to Ruby. **New wallets are unchanged**: 12 words, or 12 / 24 in
Advanced Setup; the BIP85 child phrases stay 12 / 24 too.

- **Screens**: Restore Wallet now lists `12 Words`, `24 Words`, `Other Lengths` (and `Scan QR` on a board with a
  camera); `Other Lengths` opens a second menu with `15 Words`, `18 Words`, `21 Words` (a menu holds 4 items).
  12 and 24 words are restored with the same button presses as before. In Advanced Setup the entry method
  (Word / Index Number) and "calculate the final word" work for every length (64 valid final words for 15 words,
  32 for 18, 16 for 21).
- **Storage** (`main/keychain.c`): the mnemonic entropy kept for a wallet with a BIP39 passphrase can be 16, 20, 24,
  28 or 32 bytes. Before, an entropy that was not 16 or 32 bytes hit a `JADE_ASSERT` (a restart of the device) in
  `keychain_cache_mnemonic_entropy`: a 15 / 18 / 21-word phrase scanned as plain words in a QR, or sent with
  `debug_set_mnemonic`, passed the BIP39 check and then reached it. The stored blob is still told apart by its
  length (entropy 16..32, seed 64, old xpriv blob 206).
- **Longer phrases are refused**: BIP39 also defines 27 to 48 words. Such a phrase passed the BIP39 check and then
  restarted the device the same way (as in Jade); now a phrase that is not 12, 15, 18, 21 or 24 words is refused
  as "Invalid recovery phrase" (`is_restorable_mnemonic`, `main/process/mnemonic.c`).
- **QR** (boards with a camera): plain words and BC-UR `crypto-bip39` of 15 / 18 / 21 words are accepted; SeedQR and
  CompactSeedQR stay 12 / 24 words (their formats define nothing else), so the "export as CompactSeedQR" offer is
  skipped for a 15 / 18 / 21-word wallet.
- **Tests**: the self check's passphrase storage test also runs with 15, 18 and 21 words;
  `tests/ruby_restore_lengths.py` loads a phrase of each length (with and without a passphrase) into a debug Ruby
  and compares the fingerprint and the Taproot account key with the ones computed on the PC.

The restored wallet is the BIP39 wallet of those words: Ruby and the DistributedCryptography wallet use the Taproot
account `m/86'/<coin>'/0'`, so coins the other wallet received on other accounts (eg. `m/84'`) are not shown there.

## [ruby-1.0.2] - 2026-12-03

ruby-1.0.1 plus:

### The HSM on Ruby

The HSM of a DistributedCryptography wallet can live on Ruby: its keys never leave Ruby, and Ruby checks every
request itself (DistributedCryptography docs `ruby-hsm-mode.md`, `hsm-key-rotation.md`).

- **The branch `m/86'/<coin>'/0'/7000'` is reserved** for the HSM on Ruby (`ruby_is_hsm_reserved_path`,
  `main/utils/util.h`): a path under it is refused wherever a path comes from the host (RPC parameters, so
  `get_xpub`, `sign_message`, ...) and by `wallet_get_hdkey`; a PSBT key path under it is not treated as Ruby's key.
  Only the `hsm_*` calls derive under it. `6000'` stays the HSM in the memory of the wallet's computer.
- **Key generations** `<branch>'/<generation>'/<index>'` for the branches 6000' and 7000': the current one and up
  to 16 decrypt-only ones, kept in flash with the wallet and erased with it. New RPCs `hsm_generations` (no screen),
  `hsm_rotate`, `hsm_finish` and `hsm_set_generation` (each confirmed on Ruby), `hsm_get_pubkey` (7000' public key).
- **HSM mode** (`hsm_enter`, after the PIN and a confirmation on Ruby that shows the wallet and the generation; the
  API key arrives encrypted to an ephemeral key of Ruby): Ruby keeps only the 7000' keys of the loaded generations
  and the API key in RAM, clears its wallet (words, master key), and answers only `hsm_request`. Each request is
  checked on Ruby: HMAC-SHA256 of the API key over `DC-HSM-HMAC-SHA256`, operation, timestamp (+-300 s), nonce
  (a nonce is never accepted twice) and the SHA-256 of every parameter. Operations: `getPubKey`,
  `getPubKeyOfGeneration`, `encrypt`, `encryptToPubKey`, `decrypt` (returns the ECDH points; the computer finishes
  BIE1), `reencrypt`, `sign`, `SignSchnorr` (BIP341 tweak + BIP340); payload up to 12 KB. The screen shows "HSM
  mode", the number of operations and the last one. HSM mode ends with **Exit HSM**, a restart, or the loss of USB
  power; `get_version_info` reports `JADE_STATE` `HSM` meanwhile.

### Payments and fuzzing

- **A payment Ruby can not sign is refused before the review screens**: the signature hash of every input Ruby
  signs with a single signature is computed before the outputs and the fee are shown, so an input whose coin script
  is malformed is refused (`-32602` "Failed to generate tx input hash") without asking the user to confirm a payment
  that then fails (finding F3 of the fuzzing, [fuzz/README.md](./fuzz/README.md); Jade does the same as Ruby did).
- **Fuzzing** ([fuzz/README.md](./fuzz/README.md)): host targets over Ruby's own code (seed split / restore,
  codex32, Taproot and MuSig2 checks, groups, MuSig2 signing sessions) and an RPC fuzzer on the QEMU emulator that
  checks what Ruby shows against what it signs. The CI build (`CONFIG_DEBUG_UNATTENDED_CI` only) logs each review
  screen for that check.

### Boards with PSRAM (M5Stack FIRE)

Only for boards **with PSRAM** (e.g. M5Stack FIRE); the M5 Basic (no PSRAM) build does not change.

- **Big group payments no longer crash a PSRAM board**: while `sign_psbt` runs, libwally's allocations for that
  task go to PSRAM first (`jade_wally_spiram_window`, `main/utils/wally_ext.c`). Before, the parsed PSBT filled the
  internal RAM and Ruby crashed after receiving the payment (e.g. Delegated 3 of 5 at 91 coins). Now the limits are
  256 coins per payment (`MAX_TX_INPUTS`) or the 401 KB message. Only public payment data goes there: every other
  task and request keeps the default allocator, because libwally also allocates secrets (BIP39 passphrase salt,
  generated words). Audited with a heap hook and a PSRAM dump: no key, nonce, word or passphrase in PSRAM.
- **MuSig2 secret nonces in internal RAM only** (`main/musig2.c`, `JADE_CALLOC_DRAM`): on a PSRAM board they
  landed in PSRAM (a calloc over 256 bytes prefers it).
- **Firmware for the M5Stack FIRE** (`configs/sdkconfig_ruby_m5fire.defaults`, `Dockerfile.m5fire`): the M5 Basic
  config with `BOARD_TYPE_M5_FIRE` and PSRAM on (`BOARD_TYPE` `M5FIRE` in `get_version_info`). Same screens, buttons
  and battery as the M5 Basic, no Bluetooth (USB only). `SPIRAM_MALLOC_ALWAYSINTERNAL=256` /
  `RESERVE_INTERNAL=65536` as the production Jade v2 and the PSRAM emulator where the limits were measured (the
  ESP-IDF defaults 16384 / 32768 fill the internal RAM sooner); no static variable in PSRAM
  (no `SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY`); NVS cache in internal RAM. Checked on a real FIRE (ESP32-D0WDQ6-V3,
  16 MB flash, 8 MB PSRAM of which the ESP32 maps 4 MB): boots, 2.9 MB of PSRAM free.

## [ruby-1.0.1] - 2026-11-21

ruby-1.0.0 plus:

- **Time Encrypted Vault bounty** ([RUBY-GROUPS.md §2.2b](./RUBY-GROUPS.md)): Ruby signs the bounty leaf
  (`<date> CHECKLOCKTIMEVERIFY DROP HASH256 <hash> EQUALVERIFY <key> CHECKSIG`) by the script path, so a Ruby wallet
  that is a bounty member can collect the bounty.

## [ruby-1.0.0] - 2026-11-21

First Ruby version. Based on **Blockstream Jade 1.0.41** (all of its security fixes) and **libwally-core 1.6.1**.
Reference hardware: **M5Stack Basic Core v2.7** (no PSRAM, no camera, USB only).

Ruby compared with Jade:

- **Bitcoin only**: Liquid / Elements removed (networks, confidential transactions, blinding keys, asset
  registry, PSET); libwally built without Elements.
- **Our device**: DistributedCryptography logo, texts say Ruby, help links go to distributedcryptography.com/ruby;
  M5Stack Basic layout, also in the QEMU web display; the emulator board runs the real board's code.
- **PIN oracle of the wallet**: the default PIN oracle is the wallet's own blind oracle, paired with only its public
  key; no Blockstream PIN server by default; a remote oracle only when chosen on Ruby before a PIN exists.
- **`get_utility_keys`**: the wallet's utility keys, sent after the PIN (the PIN is the approval).
- **Groups of the DistributedCryptography wallet** ([RUBY-GROUPS.md](./RUBY-GROUPS.md)):
  - `sign_psbt` `fee_options`: one approval for every fee level of a group payment;
  - Taproot key path of an output that also has scripts (Delegated owner), script path of `multi_a` leaves
    (Delegated member, Multi Signature);
  - `register_group` / `get_registered_groups` / `get_receive_address` of a group, so the group's change is
    recognised; a storage reserve kept for every registration;
  - MuSig2 groups (`musig2_nonces`, BIP373 fields in `sign_psbt`).
- **The seed is stored**: Ruby keeps the 64-byte BIP32 seed (Jade kept the master xpriv). Wallets set up with an
  older Ruby still open, but have no stored seed: set them up again from their recovery words to use the next item.
- **Wallet Backup / Time Encrypted Vault of a Ruby wallet** (`seed_split`): the seed is split with **codex32
  (BIP-93)** on Ruby, the contacts and their keys are shown on Ruby, and each contact's shares leave Ruby already
  encrypted to that contact.
- **Restore into a new Ruby** (`restore_seed`): a wallet recovered by a Wallet Backup / TEV group can be loaded into
  a Ruby with no wallet; the seed travels encrypted to a one-time key of Ruby, the fingerprint is confirmed on Ruby,
  then the PIN is chosen on Ruby.
- **Fuzzing**: the code that reads host data is fuzzed on a PC ([fuzz/README.md](./fuzz/README.md)); finding F2
  fixed (`sign_psbt` refuses a PSBT that parses but does not serialise).

The new RPC messages are documented in [docs/index.rst](./docs/index.rst), section "Ruby specific".
