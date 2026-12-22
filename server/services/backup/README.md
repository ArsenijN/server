# FluxDrop backups

Every night the server writes one encrypted file to cold storage: the database, `Web/secrets/`
and a list of all stored files (path, size, date). **The users' files are not in it.** If the
data disk dies, the list shows what was lost, but the files are gone.

- **Encrypted, and the server cannot open them.** It has only the public key. The private key
  belongs on an external drive, plus one more place. Losing it makes every backup useless.
- **Kept:** 14 days of nightly backups, then Sunday's only, up to 35 days. Deleted accounts
  disappear from backups after that; the Privacy Policy states this limit.
- **Checked:** the snapshot is tested before it is stored and the copy is read back after. If
  anything fails, you get an email and the old backups stay. No email arrives if the whole
  server is down.

## Set up

1. **Key**, on your own computer, with the external drive connected:

   ```bash
   ./fluxdrop-backup-key /media/you/ExternalDrive /some/second/place
   scp fluxdrop-backup.pub.asc yourserver:
   ```

2. **Share**, on the server. In `/etc/fstab` (one line; the credentials file is `root`, mode 600):

   ```
   //NAS/FluxDropCold /mnt/fluxdrop-cold cifs credentials=/etc/samba/fluxdrop-cold.cred,uid=0,gid=0,file_mode=0600,dir_mode=0700,vers=3.0,_netdev,x-systemd.automount,nofail 0 0
   ```

   ```bash
   sudo mkdir -p /mnt/fluxdrop-cold && sudo systemctl daemon-reload && sudo mount /mnt/fluxdrop-cold
   ```

3. **Install**, on the server. This also makes the first backup:

   ```bash
   sudo bash ~/servers/self-host/site/services/backup/install.sh ~/fluxdrop-backup.pub.asc
   ```

   Settings are in `/etc/fluxdrop-backup.env`. Test the alert email with
   `/usr/local/sbin/fluxdrop-backup-alert --test`.

4. **Open that first backup** (next section, step 1). Until you have done it once, you do not
   know that the key works.

After changing these scripts, deploy and run `install.sh` again without a key.

## Restore

1. On the computer with the private key:

   ```bash
   ./fluxdrop-backup-open fluxdrop-DATE.tar.zst.gpg /media/you/ExternalDrive/fluxdrop-backup-PRIVATE.asc ./opened
   ```

2. Stop the site: `sudo systemctl stop webserver-cdn webserver-http webserver-https`
3. Move the current `fluxdrop_users.db`, `fluxdrop_users.db-wal` and `fluxdrop_users.db-shm` out
   of `Web/secrets/` (keep them), then copy the opened `fluxdrop_users.db` there, owned by the
   site's user. Never leave an old `-wal` file next to a restored database.
4. Only if the secrets are lost too: `tar -xf secrets.tar -C .../site/Web`
5. Start the services and check `/status`.
6. **Repeat later deletions.** Accounts deleted after the backup was made come back as active.
   Compare with the database you moved away, if it still opens, and delete them again.
7. Delete the `opened` folder.
