# Simulated suspicious script (NOT real malware - just for YARA testing)
# This file contains patterns that YARA rules should flag

# Pattern 1: obfuscated eval
payload = "eval(base64_decode('aGVsbG8gd29ybGQ='))"

# Pattern 2: command execution string
cmd = "cmd.exe /c whoami"

# Pattern 3: long base64 blob (simulating hidden payload)
blob = "SGVsbG8gV29ybGQhIFRoaXMgaXMgYSB0ZXN0IGJhc2U2NCBibG9iIHRoYXQgaXMgbG9uZyBlbm91Z2ggdG8gdHJpZ2dlciB0aGUgWUFSQSBydWxlIGZvciBzdXNwaWNpb3VzIGJhc2U2NCBwYXlsb2Fkcy4="

print("This file is for YARA scanner testing only")
