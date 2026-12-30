# Restore

`access-quarantine status` lists manifests under `~/.access-quarantine/quarantine/`. `restore <manifest-id>` restores all; `--only <item-id>` restores one. Config-key strips restore the exact original file (hash-verified). Moved files/dirs move back; restore refuses to overwrite anything that reappeared. Close browsers/editors before restoring extensions/configs.
