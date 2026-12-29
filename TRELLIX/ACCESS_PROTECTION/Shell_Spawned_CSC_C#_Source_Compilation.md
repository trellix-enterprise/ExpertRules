# Shell Spawned CSC C# Source Compilation

## Author
Trellix

## Description
This Expert rule detects cmd.exe, PowerShell or pwsh.exe launching csc.exe to compile a C# source (.cs) file, which can indicate on-the-fly payload compilation.

## Rule Class
Process

## Rule TCL
```tcl
Rule {
	Process {
		Include OBJECT_NAME { -v "cmd.exe" }
		Include OBJECT_NAME { -v "pwsh.exe" }
		Include OBJECT_NAME { -v "powershell.exe" }
	}
	Target {
		Match PROCESS {
			Include OBJECT_NAME { -v "csc.exe" }
			Include PROCESS_CMD_LINE { -v "**.cs" }
			Include -access "CREATE"
		}
	}
}
```

## Tested Platforms
OS: Windows 10 20H1 x86 and Windows 11 x64
ENS: 10.7.0

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
