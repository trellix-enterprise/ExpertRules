# Ruby Web Application Spawning Command Shell or System Utilities

## Author
Trellix

## Description
This rule monitors ruby.exe and rubyw.exe processes whose command line contains the name of a common Ruby web framework or application, such as puma, thin, rails, webrick, unicorn, rackup, sinatra, mastodon or gitlab. It fires when such a process creates any of the following as a child process.

## Rule Class 
Process

## Rule TCL
```tcl
Rule {
	Process {
			Include OBJECT_NAME { -v "ruby.exe" }
			Include OBJECT_NAME { -v "rubyw.exe" }
			Include PROCESS_CMD_LINE { -v "**puma**" }
			Include PROCESS_CMD_LINE { -v "**thin**" }
			Include PROCESS_CMD_LINE { -v "**rails**" }
			Include PROCESS_CMD_LINE { -v "**webrick**" }
			Include PROCESS_CMD_LINE { -v "**unicorn**" }
			Include PROCESS_CMD_LINE { -v "**rackup**" }
			Include PROCESS_CMD_LINE { -v "**sinatra**" }
			Include PROCESS_CMD_LINE { -v "**mastodon**" }
			Include PROCESS_CMD_LINE { -v "**gitlab**" }
	}
	Target {
		Match PROCESS {
			Include OBJECT_NAME { -v "hh.exe" }
			Include OBJECT_NAME { -v "cmd.exe" }
			Include OBJECT_NAME { -v "powershell.exe" }
			Include OBJECT_NAME { -v "rundll32.exe" }
			Include OBJECT_NAME { -v "regsvr32.exe" }
			Include OBJECT_NAME { -v "wscript.exe" }
			Include OBJECT_NAME { -v "cscript.exe" }
			Include OBJECT_NAME { -v "pwsh.exe" }
			Include OBJECT_NAME { -v "tasklist.exe" }
			Include OBJECT_NAME { -v "taskkill.exe" }
			Include OBJECT_NAME { -v "tskill.exe" }
			Include OBJECT_NAME { -v "sc.exe" }
			Include OBJECT_NAME { -v "reg.exe" }
			Include OBJECT_NAME { -v "netsh.exe" }
			Include OBJECT_NAME { -v "net.exe" }
			Include OBJECT_NAME { -v "net1.exe" }
			Include OBJECT_NAME { -v "csc.exe" }
			Include OBJECT_NAME { -v "whoami.exe" }
			Include OBJECT_NAME { -v "certutil.exe" }
			Include OBJECT_NAME { -v "curl.exe" }
			Include OBJECT_NAME { -v "bitsadmin.exe"}
			Include OBJECT_NAME { -v "schtasks.exe"}
			Include OBJECT_NAME { -v "mshta.exe"}
			Include OBJECT_NAME { -v "msiexec.exe"}
			Include OBJECT_NAME { -v "wmic.exe"}
			Include OBJECT_NAME { -v "hostname.exe"}
			Include OBJECT_NAME { -v "ipconfig.exe"}
			Include OBJECT_NAME { -v "nltest.exe"}
			Include OBJECT_NAME { -v "ntdsutil.exe"}
			Include OBJECT_NAME { -v "netstat.exe"}
			Include OBJECT_NAME { -v "ftp.exe"}
			Include OBJECT_NAME { -v "vssadmin.exe"}
			Include OBJECT_NAME { -v "conhost.exe"}
			Include OBJECT_NAME { -v "installutil.exe" }
			Include -access "CREATE"
		}
	}
}
```

## Tested Platforms
OS: Win 10 x64 and x32 Bit ENS: 10.7.x

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.