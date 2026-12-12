LENORA SECURITY — CLEAN EVERY WORDPRESS SITE ON A SERVER
==========================================================

What it does, for every WordPress site on the server:
  scan   Looks only. Changes nothing. Makes a report of all sites.
  clean  Backs up each site, removes the malware, reinstalls changed WordPress / plugin / theme
         files from WordPress.org, deletes attacker accounts and their posts, logs everyone out,
         then installs the Lenora Security plugin with Admin Lock on.

While it works, nothing from the sites runs: each site's plugins, themes and must-use plugins are
switched off for that command, and the only outside address it can reach is WordPress.org. Files
it removes are moved to quarantine (they can be put back), not deleted.


1. COPY THE PACKAGE TO THE SERVER
---------------------------------
On your computer (PowerShell or Terminal), replace SERVER with the server's address:

    scp lenora-security-server.zip root@SERVER:/root/

Then log in and unpack it:

    ssh root@SERVER
    cd /root
    unzip -o lenora-security-server.zip
    cd lenora-security-server

(No unzip? Run: apt-get install -y unzip)


SWITCH EVERY SITE FROM THEMOFY SECURITY TO LENORA SECURITY (ONE COMMAND)
------------------------------------------------------------------------
After step 1 below (copy and unpack), run:

    bash lenora-security-all.sh switch

For every WordPress site it installs Lenora Security (Admin Lock, login protection and the daily check on)
and removes Themofy Security. Sites that never had Themofy Security just get Lenora Security. It ends with
"Switched: N   Errors: N". Once Lenora Security is approved on WordPress.org, all these sites update
themselves from there, so this is the last time anything has to be installed by hand.


2. SCAN (SAFE, CHANGES NOTHING)
-------------------------------
    bash lenora-security-all.sh scan

It finds every site in /home/*/htdocs/* (CloudPanel). It shows one line per site and ends with:

    Report: /root/lenora-security-server/reports/<date>-scan/report.html

To read the report on your computer:

    scp -r root@SERVER:/root/lenora-security-server/reports ./lenora-reports

Open report.html. Sites are sorted worst first: "infected" (malware found), "review" (things to
look at), "clean". report.csv opens in Excel / Google Sheets.


3. CLEAN ONE SITE FIRST
-----------------------
    bash lenora-security-all.sh clean --only=chiropro --spam

Type CLEAN when asked. Check the site in the browser and the report. If everything looks right,
clean the rest.


4. CLEAN EVERYTHING
-------------------
    bash lenora-security-all.sh clean --spam

  --spam          also moves spam posts (casino, adult, pharma titles) to the Trash
  --jobs=4        how many sites at the same time (default 4; lower it on a small server)
  --email=ADDRESS where Admin Lock sends alerts (default: each site's own admin email)
  --backup=full   also back up uploads (default: database + all files except uploads)
  --no-install    clean only, do not install the plugin / turn on Admin Lock

Backups go to each site user's home folder: /home/<site-user>/lenora-backups/


5. AFTERWARDS
-------------
* Change the passwords: server (root/SSH), CloudPanel, and every WordPress administrator.
* Everyone was logged out (new security keys): log in again.
* Admin Lock is on. To add an administrator, install a plugin or connect an app (Lenora…), go to
  Security → Protection in wp-admin and click "Allow changes for 15 minutes" first.
* Premium plugins (Elementor Pro…) cannot be compared with WordPress.org. Files added to them are
  quarantined, but reinstalling a fresh copy from the vendor is best.


UNDO
----
* A file that was needed: wp-admin → Security → Quarantine → Put back
  (or: wp lenora-security quarantine list / restore <id>)
* A whole site: restore its backup from /home/<site-user>/lenora-backups/
  (database: wp db import <file>.sql; files: tar -xzf <file>-files.tar.gz -C /home/<user>/htdocs/)


ONE SITE BY HAND
----------------
    cd /home/<user>/htdocs/<domain>
    sudo -u <user> wp --require=/opt/lenora-security/cli-safe.php --skip-plugins --skip-themes lenora-security scan
    sudo -u <user> wp --require=/opt/lenora-security/cli-safe.php --skip-plugins --skip-themes lenora-security clean --spam
