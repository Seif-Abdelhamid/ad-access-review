# Pulls a file from the DC through Run Command in chunks (Run Command output is capped at a few KB).
import subprocess, sys, base64, gzip, json
rg, src, dst = sys.argv[1:4]
script = "$b=[IO.File]::ReadAllBytes('__SRC__');$ms=New-Object IO.MemoryStream;$gz=New-Object IO.Compression.GZipStream($ms,[IO.Compression.CompressionMode]::Compress);$gz.Write($b,0,$b.Length);$gz.Close();$s=[Convert]::ToBase64String($ms.ToArray());$o=[int]'__O__';if($o -ge $s.Length){'<END>'}else{$s.Substring($o,[Math]::Min(3500,$s.Length-$o))}"
out, o = "", 0
while True:
    r = subprocess.run(["az","vm","run-command","invoke","-g",rg,"-n","dc01","--command-id","RunPowerShellScript","--scripts",script.replace("__SRC__",src).replace("__O__",str(o)),"--query","value[0].message","-o","tsv"],capture_output=True,text=True,check=True)
    part = r.stdout.strip()
    if part == "<END>" or not part: break
    out += part; o += len(part)
    if len(part) < 3500: break
open(dst,"wb").write(gzip.decompress(base64.b64decode(out)))
print(dst)
