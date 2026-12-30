# Path lists

The collection can work through a list of your own: every place you want to have, with a priority. The result page
`COLLECTION_PATHS_<case>.html` then has one line for each path: collected, not on this computer, or why not.

The lists are made from an Excel workbook with [build_path_list.py](https://github.com/subashjaganathan/linux-dfir-toolkit/blob/main/Tools/build_path_list.py). They are
not part of the public repository (`.gitignore`). Without a list the toolkit collects its built-in places as before.

| File | Read by |
|---|---|
| `windows.tsv` | `Scripts/FileSystem_Advanced/Raw_Artifacts.ps1` in the Windows toolkit |
| `linux.tsv` | `Scripts/27_path_live.sh` and `Scripts/28_path_list.sh` in the Linux toolkit |
| `other.tsv` | nothing yet: cloud, hypervisors and network devices |

## Columns

Separated by tabs, one path per line. A line that begins with `#` is a comment.

| Column | Meaning |
|---|---|
| id | Your number for the path. The report uses it. |
| priority | 1 = quick collection, 2 = full, 3 = everything, 0 = never read |
| how | `copy`, `log`, `read` (live, with a time limit), `compare` (only what differs from its package), `ntfs`, `registry`, `locate`, `efi`, `manual`, `never` |
| flags | `F` folder, `S` may hold passwords, `L` can be very large, `V` only on servers, `-` none |
| covered_by | The id of a line that already includes this one, or `-` |
| path | The path. `*` stands for any name, `C:` for the real system drive, `/home/*` for every home folder. |
| what | A short name |
| attack | MITRE ATT&CK technique, or `-` |

Files with passwords or keys are only listed. To copy them too, into one encrypted file, use `-SealSensitive`.
