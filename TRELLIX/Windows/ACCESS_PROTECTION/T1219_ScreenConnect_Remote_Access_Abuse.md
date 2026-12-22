# T1219 - ScreenConnect Remote Access Abuse

## Author
Trellix

## Description
This rule detects the ConnectWise ScreenConnect client processes launching system utilities commonly used for discovery, execution and download with encoded commands. It protects against abused or rogue ScreenConnect remote access sessions.

## Rule Class
Process

## Rule TCL
```tcl
Rule {
    Process {
            Include OBJECT_NAME { -v "ScreenConnect.ClientService.exe" }
            Include OBJECT_NAME { -v "ScreenConnect.WindowsClient.exe" }
            Include OBJECT_NAME { -v "ScreenConnect.WindowsFileManager.exe" }
            Include OBJECT_NAME { -v "ScreenConnect.WindowsBackstageShell.exe" }
    }
    Target {
        Match PROCESS {
            Include OBJECT_NAME { -v "cmd.exe" }
            Include PROCESS_CMD_LINE { -v "**powershell**-e **" }
            Include PROCESS_CMD_LINE { -v "**powershell**-ec **" }
            Include PROCESS_CMD_LINE { -v "**powershell**-enc**" }
            Include PROCESS_CMD_LINE { -v "**powershell**downloadstring**" }
            Include PROCESS_CMD_LINE { -v "**powershell**Reflection.Assembly**" }
            Include PROCESS_CMD_LINE { -v "**powershell**http**" }
            Include PROCESS_CMD_LINE { -v "**cmd**" }
            Include PROCESS_CMD_LINE { -v "**rundll32**" }
            Include PROCESS_CMD_LINE { -v "**regsvr32**" }
            Include PROCESS_CMD_LINE { -v "**wscript**" }
            Include PROCESS_CMD_LINE { -v "**cscript**" }
            Include PROCESS_CMD_LINE { -v "**tasklist**" }
            Include PROCESS_CMD_LINE { -v "**taskkill**" }
            Include PROCESS_CMD_LINE { -v "**tskill**" }
            Include PROCESS_CMD_LINE { -v "**sc**" }
            Include PROCESS_CMD_LINE { -v "**reg**" }
            Include PROCESS_CMD_LINE { -v "**netsh**" }
            Include PROCESS_CMD_LINE { -v "**net**" }
            Include PROCESS_CMD_LINE { -v "**net1**" }
            Include PROCESS_CMD_LINE { -v "**csc**" }
            Include PROCESS_CMD_LINE { -v "**whoami**" }
            Include PROCESS_CMD_LINE { -v "**certutil**" }
            Include PROCESS_CMD_LINE { -v "**curl**" }
            Include PROCESS_CMD_LINE { -v "**bitsadmin**"}
            Include PROCESS_CMD_LINE { -v "**schtasks**"}
            Include PROCESS_CMD_LINE { -v "**mshta**"}
            Include PROCESS_CMD_LINE { -v "**msiexec**"}
            Include PROCESS_CMD_LINE { -v "**wmic**"}
            Include PROCESS_CMD_LINE { -v "**hostname**"}
            Include PROCESS_CMD_LINE { -v "**ipconfig**"}
            Include PROCESS_CMD_LINE { -v "**nltest**"}
            Include PROCESS_CMD_LINE { -v "**ntdsutil**"}
            Include PROCESS_CMD_LINE { -v "**netstat**"}
            Include PROCESS_CMD_LINE { -v "**ftp**"}
            Include PROCESS_CMD_LINE { -v "**vssadmin**"}
            Include PROCESS_CMD_LINE { -v "**conhost**"}
            Include PROCESS_CMD_LINE { -v "**installutil**" }
            Include -access "CREATE"
        }
        Match PROCESS {
            Include OBJECT_NAME { -v "pwsh.exe" }
            Include OBJECT_NAME { -v "powershell.exe" }
            Include PROCESS_CMD_LINE { -v "**-e **" }
            Include PROCESS_CMD_LINE { -v "**-ec **" }
            Include PROCESS_CMD_LINE { -v "**-enc**" }
            Include PROCESS_CMD_LINE { -v "**downloadstring**" }
            Include PROCESS_CMD_LINE { -v "**Reflection.Assembly**" }
            Include PROCESS_CMD_LINE { -v "**http**" }
            Include -access "CREATE"
        }
        Match PROCESS {
            Include OBJECT_NAME { -v "cmd.exe" }
            Include OBJECT_NAME { -v "rundll32.exe" }
            Include OBJECT_NAME { -v "regsvr32.exe" }
            Include OBJECT_NAME { -v "wscript.exe" }
            Include OBJECT_NAME { -v "cscript.exe" }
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
OS: Windows 10 20H1 x64 and x86 ENS: 10.7.18 and 10.7.17

## Notes
Customers are advised to fine-tune the rule in their environment or disable the signature if there are false positives.
