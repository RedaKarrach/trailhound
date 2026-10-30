# Terminal demo shown at the top of the README. Regenerate with `make demo`.
# Real run: simulate a week of CloudTrail logs, then investigate the leaked key.

Output docs/assets/demo.gif

Require trailhound

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 900
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WindowBar Colorful

Env TRAILHOUND_CASES "demo-cases"

Hide
Type "rm -rf demo-cases && clear"
Enter
Sleep 300ms
Show

Type "trailhound simulate"
Sleep 400ms
Enter
Sleep 8s

Type "trailhound investigate --access-key AKIAIOSFODNN7EXAMPLE"
Sleep 400ms
Enter
Sleep 10s

Hide
Type "rm -rf demo-cases"
Enter
