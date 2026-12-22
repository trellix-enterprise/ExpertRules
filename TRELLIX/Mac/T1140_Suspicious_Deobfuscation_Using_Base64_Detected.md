# T1140 - Suspicious Deobfuscation Using Base64 Detected


## Author
Trellix

## Description

Adversaries may use Obfuscated Files or Information to hide artifacts of an intrusion from analysis. They may require separate mechanisms to decode or deobfuscate that information depending on how they intend to use it. Methods for doing that include built-in functionality of malware or by using utilities present on the system.

## Rule Class
File

## Rule TCL
```tcl
Rule {
    Process {
        Include OBJECT_NAME { -v "**" }
    }
    Target {
        Match FILE {
            Include OBJECT_NAME { -v "/bin/sh" }
            Include OBJECT_NAME { -v "/bin/zsh" }
            Include OBJECT_NAME { -v "/bin/bash" }
            Include PROCESS_CMD_LINE { -v "**base64* -d**" }
            Include -access "EXECUTE"
        }
    }
}


```

## Tested Platforms
OS: Tahoe 26.4.1 and Sequoia 15.7.7

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
