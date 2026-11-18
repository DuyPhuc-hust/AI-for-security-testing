# Design: Nightly data converter

A command-line tool, run by cron on a single build server, converts CSV files from a local directory into Parquet
files in another local directory. It has no users, no login and no network access: the server's firewall blocks all
inbound and outbound connections for the job's account. It does not use a database, does not call other services and
does not create or read any secrets. Output files are written with the permissions of the job account. Logs go to
`/var/log/converter.log` and contain only file names and row counts.
