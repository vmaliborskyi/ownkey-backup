# ownkey-backup

**Own-key encrypted backups for mobile apps: many places, chosen parts, any storage**

Phones break, get replaced or stolen. People should not lose their data, and they should not have to hand it to someone else to keep it safe.

`ownkey-backup` is an open backup module for Flutter/Dart apps:

- **Encrypted with the user's own key**: a password plus a recovery key. Nobody else, including the app's developer, can read the backup.
- **Several places at once**: Google Drive, iCloud, the user's own WebDAV/Nextcloud server, a local file, a USB drive, each with its own rotation.
- **Selective**: the user chooses which parts to back up and can split them into separately encrypted packages, for example documents meant for different people.
- **Restorable anywhere**: on a new phone, or with a small command-line decryptor that works without the app.
- **Open format**: a written specification with test vectors, so anyone can write a compatible implementation.

## Status

Planning. No code yet. The module will grow out of the backup format already used in [Archy](https://quietapps.app/archy/), and it will be adopted by three published apps: Archy, Skarbnyk and Life:)on med.lab. Development is planned for 2027, in this repository, in the open.

## Planned milestones

1. Format specification, test vectors and Dart core.
2. Automatic backups: schedule, background work, retries, several destinations, rotation per destination.
3. Open storage API: Google Drive, iCloud, WebDAV/Nextcloud, local file, USB drive.
4. Selective backups and separately encrypted packages.
5. Moving Archy, Skarbnyk and Life:)on med.lab to the module, with old backups still readable.
6. Command-line decryptor and documentation.
7. Testing on real devices (restore on a different phone) and release.

## Licences

- Code: Apache-2.0
- Specification: CC-BY-4.0
- Test vectors: CC0-1.0

## Contact

Vitaliy Maliborskiy · Quiet Apps · vitaliy@quietapps.app
