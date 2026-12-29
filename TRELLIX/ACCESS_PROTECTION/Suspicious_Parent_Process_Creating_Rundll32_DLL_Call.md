# Suspicious Parent Process Creating Rundll32 DLL Call

## Author
Trellix

## Description
This Expert rule detects command shells, script hosts, WMI and service processes launching Rundll32 with a DLL entry point on the command line, which can indicate malicious DLL execution.

## Rule Class
Process

## Rule TCL
```tcl
Rule {
	Process {
		Include OBJECT_NAME { -v "cmd.exe" }
		Include OBJECT_NAME { -v "pwsh.exe" }
		Include OBJECT_NAME { -v "powershell.exe" }
		Include OBJECT_NAME { -v "powershell_ise.exe" }
		Include OBJECT_NAME { -v "wscript.exe" }
		Include OBJECT_NAME { -v "cscript.exe" }
		Include OBJECT_NAME { -v "mshta.exe" }
		Include OBJECT_NAME { -v "taskhostw.exe" }
		Include OBJECT_NAME { -v "taskeng.exe" }
		Include OBJECT_NAME { -v "sc.exe" }
		Include OBJECT_NAME { -v "services.exe" }
		Include OBJECT_NAME { -v "wmic.exe" }
		Include OBJECT_NAME { -v "wmiprvse.exe" }
		Include OBJECT_NAME { -v "wsmprovhost.exe" }
	}
	Target {
		Match PROCESS {
			Include DESCRIPTION { -v "Windows host process (Rundll32)" }
			Include PROCESS_CMD_LINE { -v "**.dll,**" }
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
