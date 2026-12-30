# Restore

`access-quarantine status` lists manifests under `~/.access-quarantine/quarantine/`. `restore <manifest-id>` restores all; `--only <item-id>` restores one. Config-key strips restore per key from the hash-verified private backup. Moved files/dirs move back; restore refuses to overwrite anything that reappeared. Close browsers/editors before restoring extensions/configs.

Selective restore (`--only <id>`) merges only that item's JSON key into the current file: unselected items stay stripped and later edits are preserved; conflicts fail closed. Backup hashes and paths are verified before anything is written; partial restores exit nonzero and are recorded in the manifest.
