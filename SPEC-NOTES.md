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

## Mail Topics

The mail modules follow Mail Topics 0.0.7, which settles what came up while writing them:

- `<post/>` with `<start continues='' entry=''/>` contains the last old record as `<entry/>`. Members, order, 'since' and owner come from it. (10.4)
- A key packet that a member hands over is kept beside the others, with 'from', and never replaces one of the author or another member. (10.1)
- 'from' in `<history/>` begins with the entry named. (9.4)
- `<key-link/>` has a request of its own, because the result of an iq can have only one child. (6.7.3)
- `<correspondents/>` shows the list of authors, `<forget/>` deletes from it. (12.1)
- An error of the type 'modify' ends the delivery of an entry at once, any other that isn't named is retried. (9.1)
- The own server accepts the record of the user's own departure. (8.6)
- An unknown cursor leads to the oldest entry with gap='true'. (9.2)

Open: a mail service can't check the signature of another one. If somebody objects to a continued history, a dishonest member can supply the named record with a wrong signature first. Clients then ignore the objection. (18.4)
