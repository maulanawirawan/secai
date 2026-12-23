# Demo data

`fake-captcha.evtx` is a synthetic event log: a page tells a user to press
Win+R and paste a command, the command downloads a program, and a scheduled
task keeps it. Two harmless events are mixed in. No real machine, person or
domain is in it.

`rules/` holds four own Sigma rules for it. Try them:

    secai hunt --log assets/demo/fake-captcha.evtx --rules assets/demo/rules
