# Response

A Caldera plugin for doing autonomous incident response.

Please note: the config file for this plugin, `conf/response.yml`, contains a field called `auto_operation_enable`. 
Setting this value to `True` (the default value is `False`) will cause Caldera to automatically create and run Blue 
Response operations in responses to Red operations. Previously, the behavior specified by `True` was the default 
behavior for this plugin, but this had been changed due to potential user confusion.

The operations run on the blue agents of the computer on which the Red operation acts. The default adversary, Query Sysmon, reads the Sysmon log of Windows computers. Restart Caldera after a change of the config file.

[Read the full docs](https://caldera.readthedocs.io/en/latest/Plugin-library.html#response)

## Backups of files and directories

The abilities "Backup Sensitive Files", "Backup Sensitive Directories", "Backup Bash Profiles" and "Backup Powershell Profiles" keep a copy of what a user watches. "Restore File Backup" and "Restore Modified Sensitive Directory" put it back after a change. A backup is on the computer that it is from, in `/tmp/sensitive_file_backups` or `C:\Users\Public\sensitive_file_backups`, until the clean-up of the operation. The clean-up of "Backup Powershell Profiles" keeps its backups. When the operation has no other backup ability, delete them yourself.

- **The agent that has reported a change** puts back its own backup.
- **A restore first makes everything ready beside the present content.** It changes nothing, says why in one line and fails when the backup is missing, or empty without `.empty` in its name, when the backup of a directory is damaged, when the disk is full, or when the path is a link now. Look at a restored file yourself: the check for damage covers directories only. Keep free space for one more copy. A directory with tens of thousands of entries can take longer than the time limit of the ability (60 seconds by default).
- **The name of a backup says what it is.** `.whole` is a whole copy and `.empty` one of an empty file. `.part` is a copy of a directory in which something can be missing, for example a file that the agent cannot read, or a name with a line break.
- **A `.whole` backup makes a directory as it was:** visible files that are new since then are removed, and hidden files at the top of the directory stay. **A `.part` backup** puts back what it has, and everything else stays. If something was a file and is a directory now, or the other way round, nothing is put back from a `.part` backup, and from a `.whole` one only when no hidden name is above it or its own.
- **A file keeps its owner and group.** If a new file would have others, the agent writes over the present one, and if it may not write that one, it changes nothing. A file that was deleted comes back as a file of the agent, also when that is root, and its rights can be narrower than before. What is put back in a directory belongs to the agent, unless the agent runs as root. On Alpine and other systems with BusyBox, setuid and setgid bits in a directory come back when the agent runs as root.
- **A directory that holds the backups,** such as `/tmp`, stays as it is.
- **While it is put back, a backup is in `C:\Users\Public\sensitive_files_not_put_back`,** or on Linux and MacOS in `/tmp/sensitive_files_not_put_back.` with the number of the agent's user at its end, for example `.0` for root. When the restore fails, it stays there, also after the clean-up of the operation. Look at it and delete it yourself.
- **A restore that was broken off after its first change** leaves `.sensitive_directory_restore` (on Windows `.sdr`) in the directory. Both `old` and `new` in it can hold the only copy of a file. Move out what you need from both and delete it. The next restore refuses until then.

A backup from an earlier version of this plugin has a name without these endings and can be incomplete. A file is put back from it, and what it replaces is kept in the directory for backups that were not put back. A directory is put back as with a `.part` backup.
