# IIS w3wp Executable Creation

## Author
Trellix

## Description
This Expert rule detects the IIS worker process (w3wp.exe) creating or writing .exe or .dll files, which can indicate web shell or remote code execution activity staging a payload.

## Rule Class
File

## Rule TCL
```tcl
Rule {
	Process {
		Include OBJECT_NAME { -v "w3wp.exe" }
	}
	Target {
		Match FILE {
			Include OBJECT_NAME { -v "**.exe" }
			Include OBJECT_NAME { -v "**.dll" }
			Include -access "CREATE WRITE"
		}
	}
}
```

## Tested Platforms
OS: Windows 10 20H1 x86 and Windows 11 x64
ENS: 10.7.0

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
