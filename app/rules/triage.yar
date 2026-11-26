/* MIT License - local triage indicators authored for this tool.
 * A match is suspicious content, NOT a malware-family diagnosis or proof of execution.
 * No external includes, modules, networking or proprietary signature feeds. */
rule V3_Triage_Encoded_Download_Execute {
 meta:
  description = "PowerShell encoding plus download/execution pattern; review legitimate admin use"
 strings:
  $a = "FromBase64String" ascii wide nocase
  $b = "DownloadString" ascii wide nocase
  $c = "DownloadData" ascii wide nocase
  $d = "Invoke-Expression" ascii wide nocase
  $e = "IEX(" ascii wide nocase
 condition:
  filesize < 25MB and $a and 1 of ($b,$c) and 1 of ($d,$e)
}
rule V3_Triage_Script_Persistence_Encoded {
 meta:
  description = "Script combines scheduled persistence and encoded payload; requires analyst validation"
 strings:
  $a = "schtasks" ascii wide nocase
  $b = "Register-ScheduledTask" ascii wide nocase
  $c = "-EncodedCommand" ascii wide nocase
  $d = "FromBase64String" ascii wide nocase
  $e = "powershell" ascii wide nocase
 condition:
  filesize < 25MB and $e and 1 of ($a,$b) and 1 of ($c,$d)
}
rule V3_Triage_Credential_Dump_Command_Content {
 meta:
  description = "Credential-dump command text; can also appear in security tools or training material"
 strings:
  $a = "sekurlsa::logonpasswords" ascii wide nocase
  $b = "lsadump::dcsync" ascii wide nocase
 condition:
  filesize < 25MB and 1 of them
}
