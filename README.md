# Response

A Caldera plugin for doing autonomous incident response.

Please note: the config file for this plugin, `conf/response.yml`, contains a field called `auto_operation_enable`. 
Setting this value to `True` (the default value is `False`) will cause Caldera to automatically create and run Blue 
Response operations in responses to Red operations. Previously, the behavior specified by `True` was the default 
behavior for this plugin, but this had been changed due to potential user confusion.


## Backups of files and directories

The abilities "Backup Sensitive Files", "Backup Sensitive Directories", "Backup Bash Profiles" and "Backup Powershell Profiles" keep a copy of what a user watches, and "Restore File Backup" and "Restore Modified Sensitive Directory" put it back when it has changed. A backup is on the computer that it is from, in `/tmp/sensitive_file_backups` or `C:\Users\Public\sensitive_file_backups`, until the clean-up of the operation. The clean-up of "Backup Powershell Profiles" does not remove its backups. When the operation has no other backup ability, delete them yourself.

- **Only the agent that has reported a change puts something back,** with a backup that it has made itself.
- **A restore first makes everything ready beside the present content.** If the backup is missing, or empty without `.empty` in its name, the disk is full, or the path is a link now, it changes nothing, says why in one line and fails. A damaged backup of a directory is noticed too, one of a file is not: nothing in it shows that a part is missing or changed. It needs free space for one more copy, and time: a directory with tens of thousands of entries can take longer than the time limit of the ability (60 seconds, if you have not set another).
- **The name of a backup says what it is.** `.whole` is a whole copy and `.empty` one of an empty file. A directory has a backup with `.part` in its name when it is not sure that everything is in it, for example because the agent cannot read a file, or because a name has a line break.
- **A whole backup makes a directory as it was,** so visible files that are new since then are removed. Hidden files at the top of the directory stay. With a `.part` backup nothing is removed: what it has is put back, and everything else stays. If something was a file and is a directory now, or the other way round, nothing is put back from a `.part` backup, and from a whole one only when no hidden name is above it or its own.
- **A file keeps its owner and group.** If a new file would have others, the agent writes over the present one, and if it may not write that one, it changes nothing. A file that was deleted comes back as a file of the agent, also when that is root, and its rights can be narrower than before. What is put back in a directory belongs to the agent, unless the agent runs as root. On Alpine and other systems with BusyBox, an agent that is not root does not put back setuid and setgid bits in a directory.
- **A directory that holds the backups,** such as `/tmp`, is not put back.
- **While it is put back, a backup is in `C:\Users\Public\sensitive_files_not_put_back`,** or on Linux and macOS in `/tmp/sensitive_files_not_put_back.` with the number of the agent's user at its end, for example `.0` for root. When the restore could not do its work, it stays there, also after the clean-up of the operation. Look at it and delete it yourself.
- **A restore that was broken off after its first change** leaves `.sensitive_directory_restore` (on Windows `.sdr`) in the directory. Both `old` and `new` in it can hold files that are nowhere else, also not in the backup. The next restore refuses until you have moved out what you need from both and deleted it.

A backup from an earlier version of this plugin has a name without these endings. Nobody knows if it is whole. A file is put back from it, and what it replaces is kept in the directory for backups that were not put back. A directory is put back as with a `.part` backup.
