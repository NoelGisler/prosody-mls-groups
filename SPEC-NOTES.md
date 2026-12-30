# Notes on the XEPs from writing the server

The modules follow MLS 0.0.9, groups 0.0.8, one-on-one calls 0.0.3, group calls 0.0.5 and recovery code 0.0.3.

Groups 0.0.8 only clarifies 0.0.7. It settles what came up while writing the spaces version:

- `<channel/>` with private='true' in an entry is complete and replaces what is known. Without it, it contains only the changed settings. (10.3)
- The first entry of a space contains `<new-channel/>` for its open channels. (10.3)
- A state reply to 'since' doesn't list open channels. (10.1)
- Whoever becomes an admin or owner requests the state to get the administrative data. (10.1)
- `<admit/>` and `<exclude/>` on an open channel lead to `<not-allowed/>`. (10.2)
- MLS requests and archive queries to an open channel, and requests for positions and moderation to the space, lead to `<bad-request/>`. (16)
- An `<admit/>` can wait for KeyPackages, so that a later request may be carried out first. The order in the log counts. (16)

## Calls

These came up while writing `mod_calls`, and one-on-one calls 0.0.3 now says the same:

- Prosody answers disco#info for an account only to contacts who may see its presence, and mod_blocklist refuses that of blocked accounts. So a client can't find out that a stranger supports calls, and a blocked caller could notice the block there, though not from the call itself. (4, 6.4)
- A device that its own account on this server has removed can't join, also if the other account's server hosts the MLS group. The error is `<not-in-mls-group/>`. (5.1, 6.5)
- A device whose session was replaced by another device gets `<joined-elsewhere/>` when it repeats its request. (5.1, 5.3)
- `<decline/>` and `<ringing/>` from the account that has started the call lead to `<not-allowed/>`. (5.6, 6.3)
- If the caller's device is removed before anybody has answered, the reason is 'cancelled'. (6.1, 6.5)
- Whoever calls an account that they have blocked themselves gets `<not-acceptable/>`, as for other stanzas. (6.4)
- The last participants of a one-on-one call are not announced as `<left/>`, because `<ended/>` says it.

## Recovery code

- A mark belongs to the stored backup, by its hash. It thus ends by itself when a client stores another backup, also while `mod_recovery_code` was not loaded. (6.1)

## Mail

The mail modules follow Mail Topics 0.0.12, which builds on MLS and settles what came up while writing them. Not obvious from the code:

- The devices of an account are known once for the whole mail service, not for each topic, as `<devices-changed/>` comes only once. (8.3.2)
- Proposals for a letter are kept in memory. After a restart, or if there is no MLS group, the reply to a letter is `<proposals-pending/>`, and the client prepares it again. (8.4, 8.6)
- A commit can use any proposals that devices of the same account were given for this epoch. What counts is the result: exactly the active devices of the members, as far as there are KeyPackages. (8.6)
- Before a device joins by itself, the service proposes to remove all outdated devices. Otherwise an account with a new identity key couldn't join, as its old devices have the old key. Nobody has to commit these proposals; whoever writes next gets new ones. (8.3.3)
- After a refused letter with a commit, no KeyPackage that its author was given for this thread is used again. These can be a few more than the Welcome contained, for example if the author had prepared another letter before. (8.4)
- If an account server couldn't be asked, the letter goes out all the same. After the first successful delivery, the next letter has to add the devices. (8.4)
- 'author' in an invitation is absent once the topic has delivered an entry to the account. (8.3.2)
- A device counts for deleting letters once it has sent a request to the mailbox. A device that is linked but has never done so is not waited for. (9.3)
- Letters that arrived before the update are not deleted by the new rule, only after the time, as before. Topics that were kept stay. (9.3)
- After the update, the server only waits for devices that have asked for the mailbox since. A device that stays offline during that time can find a gap. (9.3)
- A new identity key voids all confirmations so far, those of devices that remain included. They confirm again with their next request. (9.3)

- The file of a `<commit-file/>` holds the whole `<commit/>` with the handshake message inside it, never the address of a second file. The own server copies it without reading it. (9.1)
- Commits of devices that joined by themselves wait for the next entry with a letter, as only such a record names an MLS group. (9.1)

## Changes from later versions

The versions above are still the ones that the modules follow as a whole. These later changes are in:

- MLS 0.0.26 and 0.0.33: the server keeps no names of devices and no backup of the identity key.
- Mail Topics 0.0.18: no list of correspondents. The notice about lost access goes to the authors of the letters in the mailbox, after `<account lost='true'/>`, and no longer because of `replace='lost'`.
- Mail Topics 0.0.21: receipts are encrypted.
- Mail Topics 0.0.29, the server side: the mailbox deletes letters once all devices have them; delivery reports, `<hold/>`, `<release/>` and `<obtained/>`; `<account/>`; limits for strangers by author, server and in total. The mail key, topic keys, private data, topic settings and kept topics can no longer be written. What earlier versions stored stays, and the mail key, topic keys and private data can still be read. See "Mail" below.
- Contact Permissions 0.0.5 and Encrypted Profiles 0.0.5. Without a list for an account, the roster decides as before.
- Encrypted Device Sync 0.0.8: the server side, which is messages for a single device, no push for one's own messages, and deleting files at the upload service.
- Account-Based Group Chat 0.0.28: space types, encrypted info and pictures, client-chosen channel IDs, no member names, `<only-for/>` reports, pruning of logs. Not included: what belongs to Encrypted Backup and the newer call drafts.
- MLS 0.0.35, section 11, and Server Delivery Receipts 0.0.11: the message cache, messages for a single device, receipts in chats and spaces. Other changes between MLS 0.0.9 and 0.0.35 are only in as far as listed here.

## Delivery

- mod_mam archives a message to oneself twice, once when it is sent and once when it arrives, and devices only get the ID of the second copy. The first one is not archived for accounts with devices.
- Entries that arrived before a device turned on Stream Management are never confirmed by it, so they hold back its position in a space until they are deleted or another device confirms them.
