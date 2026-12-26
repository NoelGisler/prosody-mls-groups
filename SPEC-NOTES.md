# Notes on the XEPs from writing the server

The modules follow MLS 0.0.6 and groups 0.0.3. All gaps found so far are settled there.

Where the text leaves room, the server does this:

- **MLS 9.9:** a `<commits/>` request without 'group-id' is answered as if it named the current MLS group. With another ID, it gets `<item-not-found/>`.
- **MLS 9.10:** a `<reset/>` request without 'group-id' gets `<bad-request/>`. If there is no MLS group, it gets `<item-not-found/>`.
- **MLS 12:** a commit made for an MLS group that has been replaced gets `<stale-epoch/>` with the current group and epoch, even if the epoch numbers are the same.
- **MLS 7.5:** a dormant device that sends `<register/>` gets `<inactive-device/>`. Only new KeyPackages make it active. The server accepts them without replace='true' too, as it has deleted the old ones already.
- **MLS 8.1:** a `<publish/>` request without a KeyPackage gets `<bad-request/>` and deletes nothing, even with replace='true'.
- **MLS 10.1:** clients must not send `<subject/>` or `<thread/>` outside of the encrypted content. The group does not check this, and passes such elements on to the members. It only refuses a `<body/>`.
