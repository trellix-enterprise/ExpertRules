# T1485 - Suspicious Deletion Of Data Using DD Utility


## Author
Trellix

## Description

Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. Data destruction is likely to render stored data irrecoverable by forensic techniques through overwriting files or data on local and remote drives.

## Rule Class
FILE

## Rule TCL
```tcl
Rule {
    Process {
        Include OBJECT_NAME { -v "**" }
    }
    Target {
        Match FILE {
            Include OBJECT_NAME { -v "**/dd" }
            Include PROCESS_CMD_LINE { -v "**if=/dev/zero**" }
            Include PROCESS_CMD_LINE { -v "**if=/dev/null**" }
            Include PROCESS_CMD_LINE { -v "**if=/dev/random**" }
            Include PROCESS_CMD_LINE { -v "**if=/dev/urandom**" }
            Include -access "EXECUTE"
        }
    }
}
```

## Tested Platforms
OS: Tahoe 26.4.1 and Sequoia 15.7.7

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
