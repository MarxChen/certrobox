# Bundled data

## common-passwords.txt.gz

Common passwords rejected when a password policy has `check_common_passwords` on
(`app/auth/password_policy.py`). Bundled so offline appliances need no network access.

| Item | Value |
| --- | --- |
| Source | [SecLists](https://github.com/danielmiessler/SecLists) by Daniel Miessler |
| Commit | `01bd31a91d11025e37c776b01edfe61c58dba784` |
| Original file | `Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` (UK NCSC list derived from Have I Been Pwned) |
| Download URL | `https://raw.githubusercontent.com/danielmiessler/SecLists/01bd31a91d11025e37c776b01edfe61c58dba784/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt` |
| Original SHA-256 | `c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0` |
| Bundled file SHA-256 | `f28574424ed1e67a7ab06d5147b80b95c93cc2adaebefaa32f293ad85c05caee` |
| Entries | 46,483 |
| License | MIT (Copyright (c) 2018 Daniel Miessler) |

Processing: each line was stripped and lowercased. Entries shorter than 8 characters were dropped,
because no policy allows passwords that short. Entries with non-printable characters were also
dropped. The rest was deduplicated, sorted, joined with `\n`, and gzip-compressed at level 9 with
mtime 0, so rebuilding gives the same bytes. Lookups lowercase the candidate password.

The original file was downloaded only from the pinned commit's `raw.githubusercontent.com` URL
above. The commit hash came from `git ls-remote`.
