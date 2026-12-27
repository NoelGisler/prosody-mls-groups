# Notes on the XEPs from writing the server

The modules follow MLS 0.0.9, groups 0.0.8 and group calls 0.0.3. All gaps found so far are settled there, and nothing is open.

Groups 0.0.8 only clarifies 0.0.7. It settles what came up while writing the spaces version:

- `<channel/>` with private='true' in an entry is complete and replaces what is known. Without it, it contains only the changed settings. (10.3)
- The first entry of a space contains `<new-channel/>` for its open channels. (10.3)
- A state reply to 'since' doesn't list open channels. (10.1)
- Whoever becomes an admin or owner requests the state to get the administrative data. (10.1)
- `<admit/>` and `<exclude/>` on an open channel lead to `<not-allowed/>`. (10.2)
- MLS requests and archive queries to an open channel, and requests for positions and moderation to the space, lead to `<bad-request/>`. (16)
- An `<admit/>` can wait for KeyPackages, so that a later request may be carried out first. The order in the log counts. (16)
