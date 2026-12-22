# T1190 - File Execution from /tmp by Java Processes

## Author
Trellix

## Description
This rule detects `java` processes executing files under `/tmp`. Exploited Java applications (for example through deserialization or JNDI injection flaws) often drop a payload into `/tmp` and run it. It protects against post-exploitation payload execution from Java-based services.

## Rule Class
Process

## Rule TCL
```tcl
Rule {
	Process {
		Include OBJECT_NAME {
			-v "**java"
		}
	}
	Target {
		Match FILE {
			Include OBJECT_NAME {
				-v "/tmp/**"
			}
			Include -access "EXECUTE"
		}
	}
}
```

## Tested Platforms
OS: Linux ENSL: 26.11

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
