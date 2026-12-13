# CFA L1 Prep Portal: iPad copy

A passphrase-locked copy of a private study portal, made for an iPad whose Safari can't open the original.
Everything except the unlock page is encrypted (AES-256-GCM, with the key derived from the passphrase by PBKDF2-SHA256), so the files here can't be read without it.

To rebuild after the portal changes:

    python3 tools/build_ipad.py <portal index.html> <data dir> <audio dir> tools/loader.template.html <key file> <out dir>

The key file is `{"passphrase": "…", "salt": "<salt from index.html>", "iter": 600000}`. With the same passphrase and salt, files whose content hasn't changed encrypt to identical bytes.
