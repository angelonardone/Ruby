#!/usr/bin/env python3
"""Ruby: a wallet restored from 12, 15, 18, 21 or 24 words is the BIP39 wallet of those words.

Runs against a DEBUG build of Ruby (an emulator, or a board with a debug firmware and NO wallet you care about:
the wallet in RAM is replaced). Each phrase is loaded with debug_set_mnemonic (the same checks and the same
keychain_cache_mnemonic_entropy() as the words typed on Ruby), then the master fingerprint and the Taproot
account key m/86'/1'/0' are compared with the ones computed here with embit.

Ruby 1.0.4: the fingerprint comes from get_master_fingerprint (get_xpub no longer answers above an account; on
an older Ruby or a Jade the script falls back to get_xpub m/0), and a BIP39 passphrase must be REFUSED (Ruby has
none); on older firmware the passphrase cases check the wallet of words + passphrase instead.

  pip install cbor2 pyserial embit
  python tests/ruby_restore_lengths.py tcp:127.0.0.1:30121      (or COM4, /dev/ttyUSB0)

ruby-1.0.2 and older (and Jade): 15, 18 and 21 words restart the device (JADE_ASSERT on the entropy length),
so those cases FAIL there with a lost connection.

The phrases are test vectors (entropy 0x7f repeated): never use them for real coins.
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from jadepy import JadeAPI  # noqa: E402
from embit import bip32, bip39  # noqa: E402
from embit.networks import NETWORKS  # noqa: E402

H = 0x80000000
ACCOUNT = [86 | H, 1 | H, 0 | H]
PASSPHRASE = 'TREZOR'


def expected(mnemonic, passphrase):
    root = bip32.HDKey.from_seed(bip39.mnemonic_to_seed(mnemonic, passphrase or ''))
    account = root.derive(ACCOUNT).to_public()
    return root.my_fingerprint.hex(), account.to_base58(NETWORKS['regtest']['xpub'])


def fingerprint_of(jade):
    try:
        return bytes(jade.get_master_fingerprint()).hex()
    except Exception as e:
        if 'Unknown method' not in str(e):
            raise
    # Jade, Ruby before 1.0.4: the master fingerprint is the parent fingerprint of a depth-1 key
    xpub = jade.get_xpub('localtest', [0])
    return bip32.HDKey.from_base58(xpub).fingerprint.hex()


def has_passphrase(jade):
    # Ruby 1.0.4 and newer have no BIP39 passphrase (and have get_master_fingerprint)
    try:
        jade.clean_reset()
        jade.set_mnemonic(bip39.mnemonic_from_bytes(b'\x7f' * 16))
        jade.get_master_fingerprint()
        return False
    except Exception as e:
        if 'Unknown method' not in str(e):
            raise
        return True


def connect(device):
    last = None
    for _ in range(40):
        try:
            jade = JadeAPI.create_serial(device=device, timeout=60)
            jade.connect()
            jade.get_version_info()
            return jade
        except Exception as e:  # the emulator is still starting
            last = e
            time.sleep(3)
    raise SystemExit(f'can not connect to {device}: {last}')


def main():
    device = sys.argv[1] if len(sys.argv) > 1 else 'tcp:127.0.0.1:30121'
    results = []

    def check(name, ok, detail=''):
        results.append(ok)
        print(('PASS  ' if ok else 'FAIL  ') + name + (('  ' + detail) if detail else ''), flush=True)

    jade = connect(device)
    print('device', device, jade.get_version_info()['JADE_VERSION'], flush=True)
    passphrase_expected = has_passphrase(jade)
    print('BIP39 passphrase:', 'supported (older firmware)' if passphrase_expected else 'must be refused', flush=True)

    for nwords in (12, 15, 18, 21, 24):
        mnemonic = bip39.mnemonic_from_bytes(b'\x7f' * (nwords // 3 * 4))
        assert len(mnemonic.split()) == nwords
        print(f'{nwords} words: {mnemonic}', flush=True)
        for passphrase in (None, PASSPHRASE):
            name = f'{nwords} words' + (' + passphrase' if passphrase else '')
            want_fp, want_xpub = expected(mnemonic, passphrase)
            if passphrase and not passphrase_expected:
                try:
                    jade.clean_reset()
                    jade.set_mnemonic(mnemonic, passphrase)
                    check(name + ' refused', False, 'accepted')
                except Exception as e:
                    check(name + ' refused', 'no BIP39 passphrase' in str(e), str(e)[:80])
                continue
            try:
                jade.clean_reset()
                assert jade.set_mnemonic(mnemonic, passphrase) is True
                got_fp = fingerprint_of(jade)
                got_xpub = jade.get_xpub('localtest', ACCOUNT)
                check(name, got_fp == want_fp and got_xpub == want_xpub,
                      f'fingerprint {got_fp}' if got_fp == want_fp else f'fingerprint {got_fp} != {want_fp}')
            except Exception as e:
                check(name, False, f'{type(e).__name__}: {e}')
                try:
                    jade.disconnect()
                except Exception:
                    pass
                time.sleep(5)
                jade = connect(device)

    # phrases that must be refused (and must not restart the device)
    good18 = bip39.mnemonic_from_bytes(b'\x7f' * 24).split()
    bad = {
        '18 words, wrong checksum': ' '.join(good18[:-1] + ['zoo']),
        '17 words': ' '.join(good18[:-1]),
        '13 words': ' '.join(good18[:13]),
        '27 words': bip39.mnemonic_from_bytes(b'\x7f' * 36),
    }
    for name, mnemonic in bad.items():
        try:
            jade.clean_reset()
            jade.set_mnemonic(mnemonic)
            check(name + ' refused', False, 'accepted')
        except Exception as e:
            refused = 'mnemonic' in str(e).lower()
            check(name + ' refused', refused, '' if refused else f'{type(e).__name__}: {e}')
            if not refused:
                time.sleep(5)
                jade = connect(device)
    try:
        version = jade.get_version_info()['JADE_VERSION']
        check('Ruby still answers', True, version)
    except Exception as e:
        check('Ruby still answers', False, str(e))

    jade.clean_reset()
    jade.disconnect()
    print(f'{sum(results)} PASS, {len(results) - sum(results)} FAIL', flush=True)
    sys.exit(0 if all(results) else 1)


if __name__ == '__main__':
    main()
