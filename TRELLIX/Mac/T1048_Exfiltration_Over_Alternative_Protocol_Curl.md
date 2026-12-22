# T1048 - Exfiltration Over Alternative Protocol: Curl


## Author
Trellix

## Description

Adversaries may steal data by exfiltrating it over an un-encrypted network protocol other than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server.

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
            Include OBJECT_NAME {-v "**/curl" }
            Include PROCESS_CMD_LINE { -v "**-F*=@**" }
            Include PROCESS_CMD_LINE { -v "**--form *=@**" }
            Include PROCESS_CMD_LINE { -v "**-T**" }
            Include PROCESS_CMD_LINE { -v "**--upload-file**" }
            Include PROCESS_CMD_LINE { -v "**-d**" }
            Include PROCESS_CMD_LINE { -v "**--data**" }
            Include -access "EXECUTE"
        }
    }
}


```

## Tested Platforms
OS: Tahoe 26.4.1 and Sequoia 15.7.7

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
