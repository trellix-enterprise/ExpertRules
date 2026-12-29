# Google Chrome Version DLL Side-Loading

## Author
Trellix

## Description
This Expert rule detects Google Chrome loading a version.dll from outside the Windows System32 and SysWOW64 folders, which can indicate DLL side-loading.

## Rule Class
File

## Rule TCL
```tcl
Rule {
	Process {
		Include DESCRIPTION { -v "Google Chrome" }
	}
	Target {
		Match FILE {
			Include OBJECT_NAME { -v "version.dll" }
			Exclude OBJECT_NAME {
				-v "**\\Windows\\System32\\version.dll"
				if { [iSystem os_arch] == 640 } {
					-v "**\\Windows\\SysWOW64\\version.dll"
				}
			}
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
