# Response

A Caldera plugin for doing autonomous incident response.

Please note: the config file for this plugin, `conf/response.yml`, contains a field called `auto_operation_enable`. 
Setting this value to `True` (the default value is `False`) will cause Caldera to automatically create and run Blue 
Response operations in responses to Red operations. Previously, the behavior specified by `True` was the default 
behavior for this plugin, but this had been changed due to potential user confusion.


## Backups of files and directories

The abilities "Backup Sensitive Files", "Backup Sensitive Directories", "Backup Bash Profiles" and "Backup Powershell Profiles" keep a copy of what a user watches, and "Restore File Backup" and "Restore Modified Sensitive Directory" put it back when it has changed. A backup is on the computer that it is from, in `/tmp/sensitive_file_backups` or `C:\Users\Public\sensitive_file_backups`, until the clean-up of the operation.

- **Only the agent that has reported a change puts something back,** with a backup that it has made itself.
- **A restore first makes everything ready beside the present content.** If the backup is damaged, the disk is full, or the path is a link now, it changes nothing, says why in one line and fails. It needs free space for one more copy.
- **The name of a backup says what it is.** `.whole` is a whole copy and `.empty` one of an empty file. A directory with something in it that the agent cannot read has a backup with `.part` in its name.
- **A whole backup makes a directory as it was,** so visible files that are new since then are removed. Hidden files at the top of the directory stay. With a `.part` backup nothing is removed: what it has is put back, and everything else stays.
- **A directory that holds the backups,** such as `/tmp`, is not put back.
- **While it is put back, a backup is in `sensitive_files_not_put_back`** beside the directory with the other backups. When the restore could not do its work, it stays there, also after the clean-up of the operation. Look at it and delete it yourself.
- **A restore that was broken off after its first change** leaves `.sensitive_directory_restore` (on Windows `.sdr`) in the directory, with what was there before in `old` and the rest of the backup in `new`. The next one refuses until you have moved out what you need and deleted it.

A backup from an earlier version of this plugin has a name without these endings. Nobody knows if it is whole. A file is put back from it, and what it replaces is kept in `sensitive_files_not_put_back`. A directory is put back as with a `.part` backup.
