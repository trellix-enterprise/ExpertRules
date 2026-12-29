# Rundll32 User Profile Path Execution

## Author
Trellix

## Description
This Expert rule detects Rundll32 executing files located in user profile or ProgramData folders, which can indicate malicious DLL execution from a writable location.

## Rule Class
File

## Rule TCL
```tcl
Rule {
	Process {
		Include DESCRIPTION { -v "Windows host process (Rundll32)" }
	}
	Target {
		Match FILE {
			Include OBJECT_NAME { -v "**\\users\\**" }
			Include OBJECT_NAME { -v "**\\ProgramData\\**" }
			Include -access "EXECUTE"
		}
	}
}
```

## Tested Platforms
OS: Windows 10 20H1 x86 and Windows 11 x64
ENS: 10.7.0

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
