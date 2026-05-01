/*
    Rule: detect_suspicious_scripts
    Author: Your Name
    Description: Detects common suspicious strings found in malicious scripts
    Reference: Learning project - YARA File Scanner
*/

rule detect_suspicious_scripts
{
    meta:
        // meta is just metadata - doesn't affect matching
        // great for documentation and attribution
        author      = "Your Name"
        description = "Detects files containing suspicious script keywords"
        severity    = "medium"
        date        = "2025-01-01"

    strings:
        // $ prefix means "this is a string pattern to look for"
        // These are plain text strings (case-insensitive with nocase)
        $s1 = "eval(base64_decode" nocase
        $s2 = "exec(base64_decode" nocase
        $s3 = "powershell -encodedcommand" nocase
        $s4 = "cmd.exe /c" nocase
        $s5 = "WScript.Shell" nocase

        // Hex pattern: looks for the bytes FF D8 FF (JPEG magic bytes hiding in wrong file)
        $hex1 = { FF D8 FF }

        // Regex pattern: matches IP addresses
        $re1 = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ 

    condition:
        // Condition decides WHEN a file matches this rule
        // "any of them" = match if AT LEAST ONE string is found
        any of them
}


rule detect_base64_payload
{
    meta:
        author      = "Your Name"
        description = "Detects suspiciously long base64 encoded content"
        severity    = "high"

    strings:
        // This regex looks for base64 strings longer than 100 chars
        // Common technique to hide shellcode or payloads
        $b64 = /[A-Za-z0-9+\/]{100,}={0,2}/

    condition:
        $b64
}


rule detect_eicar_test
{
    meta:
        author      = "Your Name"
        description = "Detects the EICAR antivirus test string - safe to use for testing"
        severity    = "info"

    strings:
        // EICAR is a harmless test string that all AV tools should flag
        // Perfect for testing your scanner works!
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}
