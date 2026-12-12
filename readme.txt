=== Lenora Security – Malware Scan, Hack Cleanup & Admin Lock ===
Contributors: themofy
Tags: security, malware, hack cleanup, malware scanner, admin
Requires at least: 6.3
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

One click cleans a hacked site: hidden admins, fake plugins, malware files, changed WordPress files and spam posts. Then it locks the door.

== Description ==

Lenora Security is made for the day you find strange administrators, plugins you never installed, or casino and betting posts on your site.

**Install, activate and click "Clean my site". That is all.** The plugin checks the whole site in the background and removes what it is sure is malware. You can watch it work under **Security** in wp-admin, or close the page: it keeps going.

= What it finds and removes =

* Hidden administrator accounts and the posts they created
* Application passwords attackers use to get back in
* Fake plugins, including ones that hide from the Plugins list
* Self-repairing malware in must-use plugins, and its hidden settings and scheduled tasks
* Changed or added WordPress files (compared with the official copy from WordPress.org; repaired with WordPress's own "Re-install")
* Backdoors added to plugins and themes (WordPress.org plugins and themes are reinstalled through WordPress's updater, never removed)
* Unknown plugins with no version, author or description, the way attackers disguise them
* Code hidden in the uploads folder
* Hidden spam links on the homepage
* Spam posts about casinos, betting, adult content and pharmacy, posts the site hides from its own visitors, and the same post published again and again (moved to the Trash)

Files are never deleted: they are moved to a quarantine folder (in uploads/lenora-security) and can be put back with one click. Posts go to the Trash. Findings the plugin is not sure about are listed for you to decide.

= Admin Lock =

After cleaning, Admin Lock stops the attacker from coming back:

* New administrators are turned into Subscribers straight away, and you get an email
* Plugins and themes cannot be installed or edited from wp-admin
* New application passwords are removed
* Requests to known malware control servers are blocked
* Password guessing is stopped: 5 wrong passwords for an account lock that address out for 15 minutes
* XML-RPC, the old remote login used for mass password guessing, is closed (it stays open when Jetpack is installed)
* Visitors can no longer list your usernames

To make a change yourself, go to Security → Protection and allow changes for 15 minutes (your password is asked).

= Every day =

After the first clean, the site is checked again once a day and certain malware is removed. You get an email when something was fixed. You can switch this off under Security → Protection.

== Installation ==

1. Plugins → Add New, search for "Lenora Security", Install Now (or Upload Plugin with the zip file).
2. Click Activate.
3. Click **Clean my site** (in the notice at the top, or under **Security** in the admin menu) and watch the clean. When it is finished, change your WordPress, hosting and database passwords.

== Frequently Asked Questions ==

= Will it delete my own files or accounts? =

Your own account is never deleted. Files are moved to quarantine, not deleted, and can be put back from Security → Quarantine. Only accounts that match how attackers create accounts are removed.

= Does it change anything before I click "Clean my site"? =

No. Until then it only blocks requests to known malware servers and keeps known fake plugins from loading. Admin Lock and the login protection are switched on by that click. You can also scan first (Security → Scan now) and choose what to fix yourself.

= I cannot install plugins any more =

That is Admin Lock. Go to Security → Protection, enter your password and click "Allow changes for 15 minutes", or switch the lock off there.

= I use premium plugins =

Premium plugins cannot be compared with WordPress.org. Files that were added to them after they were installed are quarantined, but reinstalling a fresh copy from the seller is best.

== Connections to WordPress.org ==

To tell changed files from original ones, the plugin compares the site's files with the official copies on WordPress.org. It requests the checksums of the installed WordPress, plugin and theme versions from api.wordpress.org and downloads.wordpress.org, and whether a plugin or theme exists there. Repairs use WordPress's own updater, which downloads the release packages from downloads.wordpress.org. Only the version numbers and names of the installed software are sent, no personal data. These services are run by WordPress.org: [Privacy Policy](https://wordpress.org/about/privacy/).

To check for hidden links and hidden posts, the plugin loads the site's own homepage and its public post list, like a visitor.

== Changelog ==

= 1.0.0 =
* First release.
