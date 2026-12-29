# Rundll32 Execution of Unsigned DLL

## Author
Trellix

## Description
This Expert rule detects Rundll32 executing a DLL that has no certificate chain containing an organization name, which can indicate an unsigned or malicious DLL.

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
			Include OBJECT_NAME { -v "**.dll" }
			Exclude CERT_NAME_CHAINED { -v "**O=**" }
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
