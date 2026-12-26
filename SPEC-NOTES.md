# Gaps in the XEPs found while writing the server

All gaps found so far are settled in MLS 0.0.5 and groups 0.0.2, and the modules follow the new text. Nothing is open.

The last two changes, in MLS 0.0.5:

- **9.5:** while an Add is pending, the server proposes no other Add for the same account with a different identity key, or for the same device ID. It waits for the next epoch.
- **9.6:** a client switches to the new epoch on `<committed/>` before it handles the next stanza. The next proposals can follow directly, and a client that is late drops them.
