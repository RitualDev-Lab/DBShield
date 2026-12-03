# Charm VHS script — DBShield 45-second real disaster prevented demo
# Install VHS: https://github.com/charmbracelet/vhs
# Run: vhs assets/demo.tape

Output assets/demo.gif

Set Shell "powershell"
Set FontSize 15
Set Width 1160
Set Height 680
Set Padding 24
Set Theme "TokyoNight"
Set TypingSpeed 30ms

Hide
Type "function prompt { '$ ' }"
Enter
Type "function dbshield { node dist/cli.js @args }"
Enter
Type "Clear-Host"
Enter
Sleep 500ms
Show

Type "# Disaster #1: Agent runs DROP TABLE, unindexed scan + leaks PII -> Slack [Approve / Reject]"
Enter
Sleep 400ms
Type "dbshield demo"
Enter
Sleep 5.5s

Type "# Disaster #2: Export verifiable SOC 2 / PCI-DSS / HIPAA / GDPR / EU AI Act PDF audit pack"
Enter
Sleep 400ms
Type "dbshield report --compliance soc2 --audit-pdf ./dbshield-soc2.pdf"
Enter
Sleep 3.5s
