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

## Mail

The mail modules follow Mail Topics 0.0.12, which builds on MLS and settles what came up while writing them. Not obvious from the code:

- The devices of an account are known once for the whole mail service, not for each topic, as `<devices-changed/>` comes only once. (8.3.2)
- Proposals for a letter are kept in memory. After a restart, or if there is no MLS group, the reply to a letter is `<proposals-pending/>`, and the client prepares it again. (8.4, 8.6)
- A commit can use any proposals that devices of the same account were given for this epoch. What counts is the result: exactly the active devices of the members, as far as there are KeyPackages. (8.6)
- Before a device joins by itself, the service proposes to remove all outdated devices. Otherwise an account with a new identity key couldn't join, as its old devices have the old key. Nobody has to commit these proposals; whoever writes next gets new ones. (8.3.3)
- After a refused letter with a commit, no KeyPackage that its author was given for this thread is used again. These can be a few more than the Welcome contained, for example if the author had prepared another letter before. (8.4)
- If an account server couldn't be asked, the letter goes out all the same. After the first successful delivery, the next letter has to add the devices. (8.4)
- 'author' in an invitation is absent once the topic has delivered an entry to the account. (8.3.2)
- A `<position/>` with 'delivered' replaces the whole list of unreadable entries. (9.5)

- The file of a `<commit-file/>` holds the whole `<commit/>` with the handshake message inside it, never the address of a second file. The own server copies it without reading it. (9.1)
- Commits of devices that joined by themselves wait for the next entry with a letter, as only such a record names an MLS group. (9.1)
